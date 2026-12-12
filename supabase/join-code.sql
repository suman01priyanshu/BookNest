-- BookNest join code: one permanent code. Anyone who has it can connect with the owner, once.
-- Run in Supabase Dashboard -> SQL Editor AFTER supabase/schema.sql and
-- supabase/security-recovery-profiles.sql. Safe to run again.
--
-- First setup (once) from the SQL Editor. Do not paste the code into chat:
--   select public.booknest_set_join_code('your_username', 'your-code-here');
-- After that, the owner changes the code from the app (sidebar button, owner account only).
-- The code must be 8 to 64 characters. Changing it only affects new joins; existing chats stay.

begin;

-- The owner and the hashed code. One row only.
create table if not exists public.booknest_join_settings (
  id int primary key default 1 check (id = 1),
  owner_id uuid not null references public.profiles(id) on delete cascade on update cascade,
  code_hash text not null,
  updated_at timestamptz not null default now()
);
alter table public.booknest_join_settings enable row level security;
revoke all on public.booknest_join_settings from anon, authenticated;

-- Wrong-code counter. The lock is global on purpose: each new anonymous visitor gets a new
-- user id, so a per-user limit would not stop guessing.
create table if not exists public.booknest_join_attempts (
  id int primary key default 1 check (id = 1),
  failed_count int not null default 0,
  locked_until timestamptz
);
alter table public.booknest_join_attempts enable row level security;
revoke all on public.booknest_join_attempts from anon, authenticated;
insert into public.booknest_join_attempts(id) values (1) on conflict (id) do nothing;

-- Owner only, from the SQL Editor (no one signed in through the app can call it).
create or replace function public.booknest_set_join_code(p_username text, p_code text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_owner uuid;
begin
  if p_code is null or char_length(p_code) < 8 or char_length(p_code) > 64 then
    raise exception 'Code must be 8 to 64 characters';
  end if;
  select id into v_owner from public.profiles
  where username = lower(trim(coalesce(p_username, '')));
  if v_owner is null then raise exception 'No profile with that username'; end if;

  insert into public.booknest_join_settings(id, owner_id, code_hash)
  values (1, v_owner, extensions.crypt(p_code, extensions.gen_salt('bf')))
  on conflict (id) do update
    set owner_id = excluded.owner_id, code_hash = excluded.code_hash, updated_at = now();

  update public.booknest_join_attempts set failed_count = 0, locked_until = null where id = 1;
end;
$$;

-- Used by the app. Returns 'ok' (with conversation_id and new), 'wrong', 'locked', 'self' or 'not_set'.
create or replace function public.booknest_join_with_code(p_code text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_owner uuid;
  v_hash text;
  v_failed int;
  v_locked timestamptz;
  v_conv uuid;
begin
  if auth.uid() is null then raise exception 'Please sign in first'; end if;

  select owner_id, code_hash into v_owner, v_hash from public.booknest_join_settings where id = 1;
  if v_owner is null then return jsonb_build_object('status', 'not_set'); end if;
  if v_owner = auth.uid() then return jsonb_build_object('status', 'self'); end if;

  select failed_count, locked_until into v_failed, v_locked
  from public.booknest_join_attempts where id = 1 for update;

  if v_locked is not null and v_locked > now() then
    return jsonb_build_object('status', 'locked');
  end if;
  if v_locked is not null then
    v_failed := 0;  -- the lock has expired, so counting starts again
  end if;

  if p_code is null or extensions.crypt(p_code, v_hash) <> v_hash then
    v_failed := v_failed + 1;
    update public.booknest_join_attempts
    set failed_count = case when v_failed >= 5 then 0 else v_failed end,
        locked_until = case when v_failed >= 5 then now() + interval '10 minutes' else null end
    where id = 1;
    return jsonb_build_object('status', case when v_failed >= 5 then 'locked' else 'wrong' end);
  end if;

  update public.booknest_join_attempts set failed_count = 0, locked_until = null where id = 1;

  -- Already connected? Return the same chat, so joining again does not make a duplicate.
  select c.id into v_conv
  from public.conversations c
  join public.conversation_members me on me.conversation_id = c.id and me.user_id = auth.uid()
  join public.conversation_members them on them.conversation_id = c.id and them.user_id = v_owner
  limit 1;
  if v_conv is not null then
    return jsonb_build_object('status', 'ok', 'conversation_id', v_conv, 'new', false);
  end if;

  insert into public.conversations default values returning id into v_conv;
  insert into public.conversation_members(conversation_id, user_id)
    values (v_conv, v_owner), (v_conv, auth.uid());
  return jsonb_build_object('status', 'ok', 'conversation_id', v_conv, 'new', true);
end;
$$;

-- Owner check for the app: true only for the account that owns the join code.
create or replace function public.booknest_is_join_owner()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.booknest_join_settings
    where id = 1 and owner_id = auth.uid()
  );
$$;

-- Owner changes the code from the app (the code is never sent back to the app).
create or replace function public.booknest_change_join_code(p_code text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not public.booknest_is_join_owner() then
    raise exception 'Only the owner can change the join code';
  end if;
  if p_code is null or char_length(p_code) < 8 or char_length(p_code) > 64 then
    raise exception 'Code must be 8 to 64 characters';
  end if;
  update public.booknest_join_settings
  set code_hash = extensions.crypt(p_code, extensions.gen_salt('bf')), updated_at = now()
  where id = 1;
  update public.booknest_join_attempts set failed_count = 0, locked_until = null where id = 1;
end;
$$;

revoke all on function public.booknest_set_join_code(text,text) from public, anon, authenticated;
revoke all on function public.booknest_join_with_code(text) from public, anon;
grant execute on function public.booknest_join_with_code(text) to authenticated;
grant execute on function public.booknest_is_join_owner() to authenticated;
grant execute on function public.booknest_change_join_code(text) to authenticated;

commit;
