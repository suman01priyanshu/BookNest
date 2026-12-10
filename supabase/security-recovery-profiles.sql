-- BookNest security fixes: recovery codes, recovery attempt limit, profile visibility.
-- Run in Supabase Dashboard -> SQL Editor AFTER supabase/schema.sql.
-- (On a fresh setup, run it after media-retention.sql too.) Safe to re-run.
begin;

-- 1) Foreign keys that let account recovery move a profile row to a new anonymous ID.
--    Same definitions as recovery-fix.sql, so this file works even if that patch was never run.
alter table public.conversation_members drop constraint if exists conversation_members_user_id_fkey;
alter table public.conversation_members add constraint conversation_members_user_id_fkey
  foreign key (user_id) references public.profiles(id) on delete cascade on update cascade;

alter table public.messages drop constraint if exists messages_sender_id_fkey;
alter table public.messages add constraint messages_sender_id_fkey
  foreign key (sender_id) references public.profiles(id) on delete cascade on update cascade;

alter table public.booknest_invites drop constraint if exists booknest_invites_created_by_fkey;
alter table public.booknest_invites add constraint booknest_invites_created_by_fkey
  foreign key (created_by) references public.profiles(id) on delete cascade on update cascade;

alter table public.booknest_invites drop constraint if exists booknest_invites_used_by_fkey;
alter table public.booknest_invites add constraint booknest_invites_used_by_fkey
  foreign key (used_by) references public.profiles(id) on delete set null on update cascade;

alter table public.booknest_hidden_chats drop constraint if exists booknest_hidden_chats_user_id_fkey;
alter table public.booknest_hidden_chats add constraint booknest_hidden_chats_user_id_fkey
  foreign key (user_id) references public.profiles(id) on delete cascade on update cascade;

alter table public.message_reactions drop constraint if exists message_reactions_user_id_fkey;
alter table public.message_reactions add constraint message_reactions_user_id_fkey
  foreign key (user_id) references public.profiles(id) on delete cascade on update cascade;

alter table public.booknest_recovery drop constraint if exists booknest_recovery_user_id_fkey;
alter table public.booknest_recovery add constraint booknest_recovery_user_id_fkey
  foreign key (user_id) references public.profiles(id) on delete cascade on update cascade;

-- 2) New recovery codes must be 8 to 64 characters. Codes that already exist keep working
--    for recovery until the user sets a new one.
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
  if p_code is null or char_length(trim(p_code)) < 8 or char_length(p_code) > 64 then
    raise exception 'Recovery code must be 8 to 64 characters';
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

-- 3) Wrong-code counter per username. After 5 wrong codes the username is locked for 15 minutes.
--    Row-level security is on with no policies, so only these functions can touch the table.
create table if not exists public.booknest_recovery_attempts (
  username text primary key references public.booknest_recovery(username) on delete cascade,
  failed_count int not null default 0,
  locked_until timestamptz
);
alter table public.booknest_recovery_attempts enable row level security;
revoke all on public.booknest_recovery_attempts from anon, authenticated;

-- The new recovery function returns a status instead of raising an error for a wrong code.
-- Raising would roll back the counter update, so the limit would never work.
-- Returns: 'ok' (recovered), 'wrong' (wrong code or unknown username), 'locked' (too many tries).
create or replace function public.booknest_recover_account_v2(p_username text, p_code text)
returns text
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_username text;
  v_old_user uuid;
  v_hash text;
  v_failed int;
  v_locked timestamptz;
begin
  if auth.uid() is null then raise exception 'Please sign in first'; end if;
  v_username := lower(trim(coalesce(p_username,'')));

  select user_id, code_hash into v_old_user, v_hash
  from public.booknest_recovery
  where username = v_username
  for update;
  -- "No such username" and "wrong code" get the same answer, so usernames cannot be probed here.
  if not found or v_hash is null then
    return 'wrong';
  end if;

  insert into public.booknest_recovery_attempts(username) values (v_username)
  on conflict (username) do nothing;
  select failed_count, locked_until into v_failed, v_locked
  from public.booknest_recovery_attempts
  where username = v_username
  for update;

  if v_locked is not null and v_locked > now() then
    return 'locked';
  end if;
  if v_locked is not null then
    v_failed := 0;  -- the lock has expired, so counting starts again
  end if;

  if p_code is null or extensions.crypt(p_code, v_hash) <> v_hash then
    v_failed := v_failed + 1;
    if v_failed >= 5 then
      update public.booknest_recovery_attempts
      set failed_count = 0, locked_until = now() + interval '15 minutes'
      where username = v_username;
      return 'locked';
    end if;
    update public.booknest_recovery_attempts
    set failed_count = v_failed, locked_until = null
    where username = v_username;
    return 'wrong';
  end if;

  delete from public.booknest_recovery_attempts where username = v_username;

  if v_old_user = auth.uid() then return 'ok'; end if;

  -- Remove only the empty temporary profile created for this fresh anonymous session.
  delete from public.booknest_recovery where user_id = auth.uid();
  delete from public.profiles where id = auth.uid();

  -- Moving the profile row keeps all chat data, because the foreign keys cascade on update.
  update public.profiles set id = auth.uid() where id = v_old_user;
  if not found then
    raise exception 'The saved BookNest profile no longer exists';
  end if;
  return 'ok';
end;
$$;

revoke all on function public.booknest_recover_account_v2(text,text) from public, anon;
grant execute on function public.booknest_recover_account_v2(text,text) to authenticated;

-- The old recovery function had no attempt limit, so remove it completely.
drop function if exists public.booknest_recover_account(text,text);

revoke all on function public.booknest_set_recovery(text,text) from public, anon;
grant execute on function public.booknest_set_recovery(text,text) to authenticated;

-- 4) Profiles: a user can see their own profile and profiles of people they share a chat with.
--    Before, every signed-in user (including automatic anonymous sessions) could read all profiles.
drop policy if exists "Authenticated users can view profiles" on public.profiles;
drop policy if exists "Users can view profiles of people they share a chat with" on public.profiles;
create policy "Users can view profiles of people they share a chat with" on public.profiles
for select to authenticated
using (
  id = auth.uid()
  or exists (
    select 1 from public.conversation_members them
    where them.user_id = profiles.id
      and public.booknest_is_member(them.conversation_id)
  )
);

commit;
