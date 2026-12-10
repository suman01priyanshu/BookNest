-- BookNest private one-to-one messaging schema
-- Run this entire file in Supabase Dashboard -> SQL Editor -> New query.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text unique not null check (char_length(username) between 3 and 24),
  display_name text,
  created_at timestamptz not null default now()
);

create table if not exists public.conversations (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now()
);

create table if not exists public.conversation_members (
  conversation_id uuid not null references public.conversations(id) on delete cascade,
  user_id uuid not null constraint conversation_members_user_id_fkey references public.profiles(id) on delete cascade,
  joined_at timestamptz not null default now(),
  primary key (conversation_id, user_id)
);

create table if not exists public.messages (
  id uuid primary key default gen_random_uuid(),
  conversation_id uuid not null references public.conversations(id) on delete cascade,
  sender_id uuid not null references public.profiles(id) on delete cascade,
  body text not null check (char_length(body) between 1 and 4000),
  created_at timestamptz not null default now()
);
create index if not exists messages_conversation_created_idx on public.messages(conversation_id, created_at);

create table if not exists public.booknest_invites (
  id uuid primary key default gen_random_uuid(),
  token text unique not null,
  created_by uuid not null references public.profiles(id) on delete cascade,
  used_by uuid references public.profiles(id) on delete set null,
  conversation_id uuid references public.conversations(id) on delete set null,
  expires_at timestamptz not null default (now() + interval '24 hours'),
  created_at timestamptz not null default now()
);

-- Create a profile automatically when a new Auth user signs up.
create or replace function public.booknest_new_profile()
returns trigger language plpgsql security definer set search_path = ''
as $$
declare
  chosen_username text;
begin
  chosen_username := coalesce(new.raw_user_meta_data->>'username', split_part(new.email, '@', 1), 'guest_' || substr(new.id::text, 1, 8));
  chosen_username := regexp_replace(lower(chosen_username), '[^a-z0-9_]', '', 'g');
  if char_length(chosen_username) < 3 then chosen_username := 'user_' || substr(new.id::text, 1, 8); end if;
  insert into public.profiles(id, username, display_name)
  values(new.id, left(chosen_username,24), coalesce(new.raw_user_meta_data->>'display_name', chosen_username))
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created_booknest on auth.users;
create trigger on_auth_user_created_booknest
after insert on auth.users for each row execute procedure public.booknest_new_profile();

alter table public.profiles enable row level security;
alter table public.conversations enable row level security;
alter table public.conversation_members enable row level security;
alter table public.messages enable row level security;
alter table public.booknest_invites enable row level security;

drop policy if exists "Authenticated users can view profiles" on public.profiles;
create policy "Authenticated users can view profiles" on public.profiles
for select to authenticated using (true);
drop policy if exists "Users can update their own profile" on public.profiles;
create policy "Users can update their own profile" on public.profiles
for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

-- Security-definer helper avoids recursive RLS when membership policies
-- need to check the conversation_members table itself.
create or replace function public.booknest_is_member(p_conversation_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.conversation_members cm
    where cm.conversation_id = p_conversation_id and cm.user_id = auth.uid()
  );
$$;
revoke all on function public.booknest_is_member(uuid) from public;
grant execute on function public.booknest_is_member(uuid) to authenticated;

drop policy if exists "Members can view their conversations" on public.conversations;
create policy "Members can view their conversations" on public.conversations
for select to authenticated using (public.booknest_is_member(id));

drop policy if exists "Members can view conversation membership" on public.conversation_members;
create policy "Members can view conversation membership" on public.conversation_members
for select to authenticated using (public.booknest_is_member(conversation_id));

drop policy if exists "Members can read messages" on public.messages;
create policy "Members can read messages" on public.messages
for select to authenticated using (public.booknest_is_member(conversation_id));
drop policy if exists "Members can send messages as themselves" on public.messages;
create policy "Members can send messages as themselves" on public.messages
for insert to authenticated with check (
  sender_id = auth.uid() and public.booknest_is_member(conversation_id)
);

-- No direct client insert/update access to conversations, memberships, or invite rows.
revoke all on public.booknest_invites from anon, authenticated;
grant select on public.profiles, public.conversations, public.conversation_members, public.messages to authenticated;
grant update (display_name) on public.profiles to authenticated;
grant insert on public.messages to authenticated;

create or replace function public.create_booknest_invite()
returns text
language plpgsql
security definer
set search_path = ''
as $$
declare
  new_token text;
begin
  if auth.uid() is null then raise exception 'Please sign in first'; end if;
  new_token := replace(gen_random_uuid()::text, '-', '') || replace(gen_random_uuid()::text, '-', '');
  insert into public.booknest_invites(token, created_by, expires_at)
  values(new_token, auth.uid(), now() + interval '24 hours');
  return new_token;
end;
$$;

create or replace function public.accept_booknest_invite(invite_token text)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  invite_row public.booknest_invites%rowtype;
  new_conversation uuid;
begin
  if auth.uid() is null then raise exception 'Please sign in first'; end if;
  select * into invite_row from public.booknest_invites
    where token = invite_token and expires_at > now()
    for update;
  if not found then raise exception 'This invite link is invalid or expired'; end if;
  if invite_row.created_by = auth.uid() then raise exception 'You cannot accept your own invite'; end if;
  if invite_row.used_by is not null then raise exception 'This invite link has already been used'; end if;

  insert into public.conversations default values returning id into new_conversation;
  insert into public.conversation_members(conversation_id,user_id)
    values(new_conversation, invite_row.created_by), (new_conversation, auth.uid());
  update public.booknest_invites
    set used_by = auth.uid(), conversation_id = new_conversation
    where id = invite_row.id;
  return new_conversation;
end;
$$;

revoke all on function public.create_booknest_invite() from public;
revoke all on function public.accept_booknest_invite(text) from public;
grant execute on function public.create_booknest_invite() to authenticated;
grant execute on function public.accept_booknest_invite(text) to authenticated;

-- Enable Realtime updates for messages (safe to run more than once).
do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'messages'
  ) then
    alter publication supabase_realtime add table public.messages;
  end if;
end $$;


-- BookNest media, message expiry, and sender deletion upgrades.
-- Re-running this section is safe.

alter table public.messages alter column body drop not null;
alter table public.messages add column if not exists attachment_path text;
alter table public.messages add column if not exists attachment_type text;
alter table public.messages add column if not exists expires_at timestamptz;
do $$ begin
  if not exists (select 1 from pg_constraint where conname='messages_body_or_attachment_check') then
    alter table public.messages add constraint messages_body_or_attachment_check
      check (body is not null or attachment_path is not null);
  end if;
end $$;

grant delete on public.messages to authenticated;
drop policy if exists "Senders can delete their own messages" on public.messages;
create policy "Senders can delete their own messages" on public.messages
for delete to authenticated using (sender_id = auth.uid() and public.booknest_is_member(conversation_id));

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('booknest-media', 'booknest-media', false, 52428800, array['image/jpeg','image/png','image/gif','image/webp','image/heic','video/mp4','video/webm','video/quicktime','video/3gpp'])
on conflict (id) do update set public=false, file_size_limit=52428800,
  allowed_mime_types=excluded.allowed_mime_types;

drop policy if exists "Conversation members can view BookNest media" on storage.objects;
create policy "Conversation members can view BookNest media" on storage.objects
for select to authenticated using (
  bucket_id='booknest-media' and public.booknest_is_member(((storage.foldername(name))[1])::uuid)
);
drop policy if exists "Members can upload their own BookNest media" on storage.objects;
create policy "Members can upload their own BookNest media" on storage.objects
for insert to authenticated with check (
  bucket_id='booknest-media'
  and (storage.foldername(name))[2]=auth.uid()::text
  and public.booknest_is_member(((storage.foldername(name))[1])::uuid)
);
drop policy if exists "Uploaders can delete their own BookNest media" on storage.objects;
create policy "Uploaders can delete their own BookNest media" on storage.objects
for delete to authenticated using (
  bucket_id='booknest-media' and (storage.foldername(name))[2]=auth.uid()::text
  and public.booknest_is_member(((storage.foldername(name))[1])::uuid)
);

create or replace function public.cleanup_expired_booknest_messages()
returns integer language plpgsql security definer set search_path = '' as $$
declare removed_count integer;
begin
  delete from storage.objects so
  using public.messages m
  where m.expires_at is not null and m.expires_at <= now()
    and m.attachment_path is not null
    and so.bucket_id='booknest-media' and so.name=m.attachment_path;
  delete from public.messages where expires_at is not null and expires_at <= now();
  get diagnostics removed_count = row_count;
  return removed_count;
end;
$$;
revoke all on function public.cleanup_expired_booknest_messages() from public;
grant execute on function public.cleanup_expired_booknest_messages() to authenticated;

-- Essential messaging upgrades (idempotent).
alter table public.profiles add column if not exists last_seen timestamptz;
alter table public.profiles add column if not exists avatar_path text;
alter table public.messages add column if not exists edited_at timestamptz;
alter table public.messages add column if not exists reply_to_id uuid references public.messages(id) on delete set null;
alter table public.messages replica identity full;

create table if not exists public.message_reactions (
  id uuid primary key default gen_random_uuid(),
  message_id uuid not null references public.messages(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  emoji text not null check (char_length(emoji) between 1 and 16),
  created_at timestamptz not null default now(),
  unique(message_id,user_id,emoji)
);
alter table public.message_reactions enable row level security;
drop policy if exists "Members can read reactions" on public.message_reactions;
create policy "Members can read reactions" on public.message_reactions
for select to authenticated using (
  exists(select 1 from public.messages m where m.id=message_id and public.booknest_is_member(m.conversation_id))
);
drop policy if exists "Members can react to messages" on public.message_reactions;
create policy "Members can react to messages" on public.message_reactions
for insert to authenticated with check (
  user_id=auth.uid() and exists(select 1 from public.messages m where m.id=message_id and public.booknest_is_member(m.conversation_id))
);
drop policy if exists "Users can remove own reactions" on public.message_reactions;
create policy "Users can remove own reactions" on public.message_reactions
for delete to authenticated using (user_id=auth.uid());
grant select,insert,delete on public.message_reactions to authenticated;

create or replace function public.booknest_mark_delivered(p_message_id uuid)
returns void language plpgsql security definer set search_path = '' as $$
begin
  update public.messages m set delivered_at=coalesce(m.delivered_at,now())
  where m.id=p_message_id and m.sender_id<>auth.uid()
    and public.booknest_is_member(m.conversation_id);
end;
$$;
revoke all on function public.booknest_mark_delivered(uuid) from public;
grant execute on function public.booknest_mark_delivered(uuid) to authenticated;

create or replace function public.booknest_mark_read(p_message_id uuid)
returns void language plpgsql security definer set search_path = '' as $$
begin
  update public.messages m set read_at=now()
  where m.id=p_message_id and m.sender_id<>auth.uid()
    and public.booknest_is_member(m.conversation_id);
end;
$$;
revoke all on function public.booknest_mark_read(uuid) from public;
grant execute on function public.booknest_mark_read(uuid) to authenticated;

create or replace function public.booknest_edit_message(p_message_id uuid,p_body text)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if char_length(trim(p_body)) < 1 or char_length(p_body)>4000 then
    raise exception 'Message must be between 1 and 4000 characters';
  end if;
  update public.messages set body=p_body,edited_at=now()
  where id=p_message_id and sender_id=auth.uid()
    and public.booknest_is_member(conversation_id);
  if not found then raise exception 'Message not found or not yours'; end if;
end;
$$;
revoke all on function public.booknest_edit_message(uuid,text) from public;
grant execute on function public.booknest_edit_message(uuid,text) to authenticated;

-- Realtime reaction changes.
do $$ begin
  if not exists (select 1 from pg_publication_tables where pubname='supabase_realtime' and schemaname='public' and tablename='message_reactions') then
    alter publication supabase_realtime add table public.message_reactions;
  end if;
end $$;


-- Final essentials compatibility fixes.
alter table public.profiles add column if not exists avatar_url text;
alter table public.messages add column if not exists read_at timestamptz;
alter table public.messages add column if not exists delivered_at timestamptz;
grant update (display_name,last_seen,avatar_url) on public.profiles to authenticated;
update storage.buckets
set allowed_mime_types=array['image/jpeg','image/png','image/gif','image/webp','image/heic','video/mp4','video/webm','video/quicktime','video/3gpp','audio/webm','audio/ogg','audio/mp4','audio/mpeg']
where id='booknest-media';


-- Public profile-photo bucket (photos are public; uploads are restricted to each user's own folder)
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('booknest-avatars', 'booknest-avatars', true, 5242880, array['image/jpeg','image/png','image/webp','image/gif'])
on conflict (id) do update set public=true, file_size_limit=5242880, allowed_mime_types=excluded.allowed_mime_types;

drop policy if exists "Users can upload own BookNest avatar" on storage.objects;
create policy "Users can upload own BookNest avatar" on storage.objects
for insert to authenticated with check (bucket_id='booknest-avatars' and (storage.foldername(name))[1]=auth.uid()::text);

drop policy if exists "Users can update own BookNest avatar" on storage.objects;
create policy "Users can update own BookNest avatar" on storage.objects
for update to authenticated using (bucket_id='booknest-avatars' and (storage.foldername(name))[1]=auth.uid()::text)
with check (bucket_id='booknest-avatars' and (storage.foldername(name))[1]=auth.uid()::text);

drop policy if exists "Users can delete own BookNest avatar" on storage.objects;
create policy "Users can delete own BookNest avatar" on storage.objects
for delete to authenticated using (bucket_id='booknest-avatars' and (storage.foldername(name))[1]=auth.uid()::text);


-- Password-protected one-time invite links (BookNest upgrade).
-- Run this complete block in Supabase SQL Editor after deploying the updated website.
create extension if not exists pgcrypto with schema extensions;
alter extension pgcrypto set schema extensions;
alter table public.booknest_invites add column if not exists password_hash text;

drop function if exists public.create_booknest_invite();
drop function if exists public.create_booknest_invite(text);
create function public.create_booknest_invite(invite_password text)
returns text
language plpgsql
security definer
set search_path = ''
as $$
declare
  new_token text;
begin
  if auth.uid() is null then raise exception 'Please sign in first'; end if;
  if invite_password is null or char_length(invite_password) < 4 or char_length(invite_password) > 128 then
    raise exception 'Password must be between 4 and 128 characters';
  end if;
  new_token := replace(gen_random_uuid()::text, '-', '') || replace(gen_random_uuid()::text, '-', '');
  insert into public.booknest_invites(token, created_by, expires_at, password_hash)
  values(new_token, auth.uid(), now() + interval '24 hours', extensions.crypt(invite_password, extensions.gen_salt('bf')));
  return new_token;
end;
$$;

drop function if exists public.accept_booknest_invite(text);
drop function if exists public.accept_booknest_invite(text,text);
create function public.accept_booknest_invite(invite_token text, invite_password text)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  invite_row public.booknest_invites%rowtype;
  new_conversation uuid;
begin
  if auth.uid() is null then raise exception 'Please sign in first'; end if;
  select * into invite_row from public.booknest_invites
    where token = invite_token and expires_at > now()
    for update;
  if not found then raise exception 'This invite link is invalid or expired'; end if;
  if invite_row.created_by = auth.uid() then raise exception 'You cannot accept your own invite'; end if;
  if invite_row.used_by is not null then raise exception 'This invite link has already been used'; end if;
  if invite_row.password_hash is null or extensions.crypt(coalesce(invite_password,''), invite_row.password_hash) <> invite_row.password_hash then
    raise exception 'Incorrect chat password';
  end if;

  insert into public.conversations default values returning id into new_conversation;
  insert into public.conversation_members(conversation_id,user_id)
    values(new_conversation, invite_row.created_by), (new_conversation, auth.uid());
  update public.booknest_invites
    set used_by = auth.uid(), conversation_id = new_conversation
    where id = invite_row.id;
  return new_conversation;
end;
$$;

revoke all on function public.create_booknest_invite(text) from public, anon;
revoke all on function public.accept_booknest_invite(text,text) from public, anon;
grant execute on function public.create_booknest_invite(text) to authenticated;
grant execute on function public.accept_booknest_invite(text,text) to authenticated;

-- WhatsApp-style delete chat for only the current user's chat list.
-- A new incoming message makes the hidden chat appear again for its recipient.
create table if not exists public.booknest_hidden_chats (
  conversation_id uuid not null references public.conversations(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  hidden_at timestamptz not null default now(),
  primary key (conversation_id, user_id)
);
alter table public.booknest_hidden_chats enable row level security;
drop policy if exists "Users can view their hidden BookNest chats" on public.booknest_hidden_chats;
create policy "Users can view their hidden BookNest chats" on public.booknest_hidden_chats
for select to authenticated using (user_id = auth.uid());
drop policy if exists "Users can hide their own BookNest chats" on public.booknest_hidden_chats;
create policy "Users can hide their own BookNest chats" on public.booknest_hidden_chats
for insert to authenticated with check (
  user_id = auth.uid() and public.booknest_is_member(conversation_id)
);
drop policy if exists "Users can unhide their own BookNest chats" on public.booknest_hidden_chats;
create policy "Users can unhide their own BookNest chats" on public.booknest_hidden_chats
for delete to authenticated using (user_id = auth.uid());
grant select, insert, delete on public.booknest_hidden_chats to authenticated;

create or replace function public.booknest_unhide_chat_for_recipients()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  delete from public.booknest_hidden_chats h
  using public.conversation_members cm
  where cm.conversation_id = new.conversation_id
    and cm.user_id <> new.sender_id
    and h.conversation_id = new.conversation_id
    and h.user_id = cm.user_id;
  return new;
end;
$$;
drop trigger if exists booknest_unhide_chat_after_new_message on public.messages;
create trigger booknest_unhide_chat_after_new_message
after insert on public.messages
for each row execute function public.booknest_unhide_chat_for_recipients();

-- Personal username + recovery-code system (same code may be used by both people).
-- Recovery migrates the old anonymous identity's BookNest data to the current
-- anonymous session after browser storage has been cleared.
create table if not exists public.booknest_recovery (
  username text primary key,
  user_id uuid not null unique references public.profiles(id) on delete cascade,
  code_hash text not null,
  updated_at timestamptz not null default now(),
  constraint booknest_recovery_username_check
    check (username = lower(username) and char_length(username) between 3 and 24)
);
alter table public.booknest_recovery enable row level security;
revoke all on public.booknest_recovery from anon, authenticated;

create or replace function public.booknest_set_recovery(p_username text, p_code text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_username text;
begin
  if auth.uid() is null then raise exception 'Please sign in first'; end if;
  v_username := lower(trim(coalesce(p_username,'')));
  if v_username !~ '^[a-z0-9_]{3,24}$' then
    raise exception 'Username must be 3-24 characters: letters, numbers or underscore';
  end if;
  if p_code is null or char_length(trim(p_code)) < 1 or char_length(p_code) > 64 then
    raise exception 'Enter a recovery code (maximum 64 characters)';
  end if;

  update public.profiles set username=v_username,
    display_name=case when display_name is null or display_name=username then v_username else display_name end
  where id=auth.uid();
  if not found then raise exception 'Your BookNest profile was not found'; end if;

  delete from public.booknest_recovery where user_id=auth.uid();
  insert into public.booknest_recovery(username,user_id,code_hash,updated_at)
  values(v_username,auth.uid(),extensions.crypt(p_code,extensions.gen_salt('bf')),now());
end;
$$;

create or replace function public.booknest_recover_account(p_username text, p_code text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_old_user uuid;
  v_hash text;
  v_username text;
begin
  if auth.uid() is null then raise exception 'Please sign in first'; end if;
  v_username := lower(trim(coalesce(p_username,'')));
  select user_id,code_hash into v_old_user,v_hash
  from public.booknest_recovery
  where username=v_username
  for update;
  if not found or v_hash is null then
    raise exception 'Username or recovery code is incorrect';
  end if;
  if p_code is null or extensions.crypt(p_code,v_hash) <> v_hash then
    raise exception 'Username or recovery code is incorrect';
  end if;
  if v_old_user=auth.uid() then return; end if;

  -- Remove only the empty temporary profile created for this fresh anonymous session.
  delete from public.booknest_recovery where user_id=auth.uid();
  delete from public.profiles where id=auth.uid();

  -- Every BookNest foreign key to profiles(id) is configured ON UPDATE CASCADE.
  -- Moving this one profile row therefore preserves and moves all related chat data.
  update public.profiles set id=auth.uid() where id=v_old_user;
  if not found then
    raise exception 'The saved BookNest profile no longer exists';
  end if;
  -- booknest_recovery.user_id follows the profile ID automatically via ON UPDATE CASCADE.
end;
$$;

revoke all on function public.booknest_set_recovery(text,text) from public, anon;
revoke all on function public.booknest_recover_account(text,text) from public, anon;
grant execute on function public.booknest_set_recovery(text,text) to authenticated;
grant execute on function public.booknest_recover_account(text,text) to authenticated;
