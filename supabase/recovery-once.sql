-- BookNest: a recovery code is set once per account. Run in Supabase Dashboard -> SQL Editor
-- AFTER supabase/security-recovery-profiles.sql. Safe to run again.
begin;

-- True when this account already has a recovery code saved. The app uses it to hide the Save button.
create or replace function public.booknest_has_recovery()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (select 1 from public.booknest_recovery where user_id = auth.uid());
$$;

-- Same as before, but refuses when this account already has a code, so the username and code
-- cannot be changed later from the app.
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
  if exists (select 1 from public.booknest_recovery where user_id = auth.uid()) then
    raise exception 'A recovery code is already saved for this account';
  end if;

  update public.profiles set username=v_username,
    display_name=case when display_name is null or display_name=username then v_username else display_name end
  where id=auth.uid();
  if not found then raise exception 'Your BookNest profile was not found'; end if;

  insert into public.booknest_recovery(username,user_id,code_hash,updated_at)
  values(v_username,auth.uid(),extensions.crypt(p_code,extensions.gen_salt('bf')),now());
end;
$$;

-- Change the username and recovery code. Needs the current recovery code. Wrong codes count
-- toward the same 15-minute lock as recovery. Returns 'ok', 'wrong' or 'locked'.
drop function if exists public.booknest_change_recovery(text,text,text);
create or replace function public.booknest_change_recovery(p_old_username text, p_old_code text, p_new_username text, p_new_code text)
returns text
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_row public.booknest_recovery%rowtype;
  v_new text;
  v_failed int;
  v_locked timestamptz;
begin
  if auth.uid() is null then raise exception 'Please sign in first'; end if;
  select * into v_row from public.booknest_recovery where user_id = auth.uid() for update;
  if not found then raise exception 'No recovery code is saved for this account yet'; end if;

  insert into public.booknest_recovery_attempts(username) values (v_row.username)
  on conflict (username) do nothing;
  select failed_count, locked_until into v_failed, v_locked
  from public.booknest_recovery_attempts where username = v_row.username for update;

  if v_locked is not null and v_locked > now() then return 'locked'; end if;
  if v_locked is not null then v_failed := 0; end if;

  -- Old username and old code must both match. A wrong username counts as a wrong try.
  if lower(trim(coalesce(p_old_username,''))) <> v_row.username
     or p_old_code is null or extensions.crypt(p_old_code, v_row.code_hash) <> v_row.code_hash then
    v_failed := v_failed + 1;
    update public.booknest_recovery_attempts
    set failed_count = case when v_failed >= 5 then 0 else v_failed end,
        locked_until = case when v_failed >= 5 then now() + interval '15 minutes' else null end
    where username = v_row.username;
    return case when v_failed >= 5 then 'locked' else 'wrong' end;
  end if;

  v_new := lower(trim(coalesce(p_new_username,'')));
  if v_new !~ '^[a-z0-9_]{3,24}$' then
    raise exception 'Username must be 3-24 characters: letters, numbers or underscore';
  end if;
  if p_new_code is null or char_length(trim(p_new_code)) < 8 or char_length(p_new_code) > 64 then
    raise exception 'Recovery code must be 8 to 64 characters';
  end if;
  if v_new <> v_row.username and (
       exists (select 1 from public.profiles where username = v_new)
    or exists (select 1 from public.booknest_recovery where username = v_new)) then
    raise exception 'That username is taken';
  end if;

  -- Clear the attempt counter first: its foreign key points at the username being changed.
  delete from public.booknest_recovery_attempts where username = v_row.username;
  update public.profiles set username = v_new,
    display_name = case when display_name is null or display_name = username then v_new else display_name end
  where id = auth.uid();
  update public.booknest_recovery
  set username = v_new, code_hash = extensions.crypt(p_new_code, extensions.gen_salt('bf')), updated_at = now()
  where user_id = auth.uid();
  return 'ok';
end;
$$;

revoke all on function public.booknest_change_recovery(text,text,text,text) from public, anon;
grant execute on function public.booknest_change_recovery(text,text,text,text) to authenticated;

revoke all on function public.booknest_has_recovery() from public, anon;
grant execute on function public.booknest_has_recovery() to authenticated;

commit;
