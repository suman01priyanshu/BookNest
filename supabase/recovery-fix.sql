-- BookNest recovery identity-transfer fix.
-- Run once in Supabase SQL Editor. Safe to re-run: constraints are replaced idempotently.
begin;

alter table public.conversation_members
  drop constraint if exists conversation_members_user_id_fkey;
alter table public.conversation_members
  add constraint conversation_members_user_id_fkey
  foreign key (user_id) references public.profiles(id)
  on delete cascade on update cascade;

alter table public.messages
  drop constraint if exists messages_sender_id_fkey;
alter table public.messages
  add constraint messages_sender_id_fkey
  foreign key (sender_id) references public.profiles(id)
  on delete cascade on update cascade;

alter table public.booknest_invites
  drop constraint if exists booknest_invites_created_by_fkey;
alter table public.booknest_invites
  add constraint booknest_invites_created_by_fkey
  foreign key (created_by) references public.profiles(id)
  on delete cascade on update cascade;

alter table public.booknest_invites
  drop constraint if exists booknest_invites_used_by_fkey;
alter table public.booknest_invites
  add constraint booknest_invites_used_by_fkey
  foreign key (used_by) references public.profiles(id)
  on delete set null on update cascade;

alter table public.booknest_hidden_chats
  drop constraint if exists booknest_hidden_chats_user_id_fkey;
alter table public.booknest_hidden_chats
  add constraint booknest_hidden_chats_user_id_fkey
  foreign key (user_id) references public.profiles(id)
  on delete cascade on update cascade;

alter table public.message_reactions
  drop constraint if exists message_reactions_user_id_fkey;
alter table public.message_reactions
  add constraint message_reactions_user_id_fkey
  foreign key (user_id) references public.profiles(id)
  on delete cascade on update cascade;

alter table public.booknest_recovery
  drop constraint if exists booknest_recovery_user_id_fkey;
alter table public.booknest_recovery
  add constraint booknest_recovery_user_id_fkey
  foreign key (user_id) references public.profiles(id)
  on delete cascade on update cascade;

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

  -- Delete only the empty temporary profile from this fresh anonymous session.
  delete from public.booknest_recovery where user_id=auth.uid();
  delete from public.profiles where id=auth.uid();

  -- ON UPDATE CASCADE moves all dependent BookNest rows with the original profile.
  update public.profiles set id=auth.uid() where id=v_old_user;
  if not found then
    raise exception 'The saved BookNest profile no longer exists';
  end if;
  -- The recovery row is also moved by its ON UPDATE CASCADE foreign key.
end;
$$;

revoke all on function public.booknest_recover_account(text,text) from public, anon;
grant execute on function public.booknest_recover_account(text,text) to authenticated;

commit;
