-- BookNest chat lock.
-- A locked chat disappears from the chat list. Typing its password in the search box and
-- pressing Enter shows it again, for this visit only. Opening the website again locks it again,
-- because unlocks are kept in memory and never stored.
-- Run in Supabase Dashboard -> SQL Editor AFTER supabase/security-recovery-profiles.sql.
-- Safe to re-run.
begin;

create table if not exists public.booknest_chat_locks (
  user_id uuid not null references public.profiles(id) on delete cascade on update cascade,
  conversation_id uuid not null references public.conversations(id) on delete cascade,
  code_hash text not null,
  primary key (user_id, conversation_id)
);
alter table public.booknest_chat_locks enable row level security;
revoke all on public.booknest_chat_locks from anon, authenticated;

-- Wrong-password counter per user, shared by unlock and remove-lock.
create table if not exists public.booknest_unlock_attempts (
  user_id uuid primary key references public.profiles(id) on delete cascade on update cascade,
  failed_count int not null default 0,
  locked_until timestamptz
);
alter table public.booknest_unlock_attempts enable row level security;
revoke all on public.booknest_unlock_attempts from anon, authenticated;

-- Lock one chat with a password (4 to 32 characters). Only chat members can do this.
-- A chat that is already locked cannot be re-locked; remove its lock first with the current password.
create or replace function public.booknest_set_chat_lock(p_conversation_id uuid, p_password text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if auth.uid() is null then raise exception 'Please sign in first'; end if;
  if not public.booknest_is_member(p_conversation_id) then raise exception 'Chat not found'; end if;
  if p_password is null or char_length(trim(p_password)) < 4 or char_length(p_password) > 32 then
    raise exception 'Password must be 4 to 32 characters';
  end if;
  if exists (
    select 1 from public.booknest_chat_locks
    where user_id = auth.uid() and conversation_id = p_conversation_id
  ) then
    raise exception 'This chat is already locked';
  end if;
  insert into public.booknest_chat_locks(user_id, conversation_id, code_hash)
  values (auth.uid(), p_conversation_id, extensions.crypt(p_password, extensions.gen_salt('bf')));
end;
$$;

-- Check a password against all of this user's chat locks.
-- Returns a status instead of raising an error, so the wrong-try counter is kept.
-- Status: 'ok' (with the matching chat ids), 'wrong', or 'locked' (5 wrong tries, 10 minutes).
create or replace function public.booknest_unlock_chats(p_password text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_failed int;
  v_locked timestamptz;
  v_ids uuid[];
begin
  if auth.uid() is null then raise exception 'Please sign in first'; end if;

  insert into public.booknest_unlock_attempts(user_id) values (auth.uid())
  on conflict (user_id) do nothing;
  select failed_count, locked_until into v_failed, v_locked
  from public.booknest_unlock_attempts
  where user_id = auth.uid()
  for update;

  if v_locked is not null and v_locked > now() then
    return jsonb_build_object('status', 'locked');
  end if;
  if v_locked is not null then
    v_failed := 0;  -- the lock has expired, so counting starts again
  end if;

  select coalesce(array_agg(l.conversation_id), '{}'::uuid[]) into v_ids
  from public.booknest_chat_locks l
  where l.user_id = auth.uid()
    and p_password is not null
    and extensions.crypt(p_password, l.code_hash) = l.code_hash;

  if coalesce(array_length(v_ids, 1), 0) = 0 then
    v_failed := v_failed + 1;
    update public.booknest_unlock_attempts
    set failed_count = case when v_failed >= 5 then 0 else v_failed end,
        locked_until = case when v_failed >= 5 then now() + interval '10 minutes' else null end
    where user_id = auth.uid();
    return jsonb_build_object('status', case when v_failed >= 5 then 'locked' else 'wrong' end);
  end if;

  delete from public.booknest_unlock_attempts where user_id = auth.uid();
  return jsonb_build_object('status', 'ok', 'ids', to_jsonb(v_ids));
end;
$$;

-- Remove one chat's lock. Needs that chat's password, and uses the same wrong-try limit.
-- Returns 'ok', 'wrong' or 'locked'.
create or replace function public.booknest_remove_chat_lock(p_conversation_id uuid, p_password text)
returns text
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_res jsonb;
begin
  v_res := public.booknest_unlock_chats(p_password);
  if v_res->>'status' <> 'ok' then
    return v_res->>'status';
  end if;
  if not ((v_res->'ids') ? p_conversation_id::text) then
    return 'wrong';
  end if;
  delete from public.booknest_chat_locks
  where user_id = auth.uid() and conversation_id = p_conversation_id;
  return 'ok';
end;
$$;

-- The chat ids this user has locked. The app uses this to hide them. No codes are returned.
create or replace function public.booknest_locked_chat_ids()
returns uuid[]
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(array_agg(conversation_id), '{}'::uuid[])
  from public.booknest_chat_locks
  where user_id = auth.uid();
$$;

revoke all on function public.booknest_set_chat_lock(uuid,text) from public, anon;
revoke all on function public.booknest_unlock_chats(text) from public, anon;
revoke all on function public.booknest_remove_chat_lock(uuid,text) from public, anon;
revoke all on function public.booknest_locked_chat_ids() from public, anon;
grant execute on function public.booknest_set_chat_lock(uuid,text) to authenticated;
grant execute on function public.booknest_unlock_chats(text) to authenticated;
grant execute on function public.booknest_remove_chat_lock(uuid,text) to authenticated;
grant execute on function public.booknest_locked_chat_ids() to authenticated;

commit;
