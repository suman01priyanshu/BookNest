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

revoke all on function public.booknest_has_recovery() from public, anon;
grant execute on function public.booknest_has_recovery() to authenticated;

commit;
