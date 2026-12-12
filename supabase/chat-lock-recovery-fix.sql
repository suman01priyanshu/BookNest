-- BookNest chat lock: account recovery fix.
-- Recovery moves a profile row to a new anonymous ID. The two chat-lock tables reference
-- profiles(id), so their foreign keys must cascade on update. Without this, recovery fails
-- for any user who has a chat lock.
-- Run in Supabase Dashboard -> SQL Editor AFTER supabase/chat-lock.sql. Safe to re-run.
begin;

alter table public.booknest_chat_locks drop constraint if exists booknest_chat_locks_user_id_fkey;
alter table public.booknest_chat_locks add constraint booknest_chat_locks_user_id_fkey
  foreign key (user_id) references public.profiles(id) on delete cascade on update cascade;

alter table public.booknest_unlock_attempts drop constraint if exists booknest_unlock_attempts_user_id_fkey;
alter table public.booknest_unlock_attempts add constraint booknest_unlock_attempts_user_id_fkey
  foreign key (user_id) references public.profiles(id) on delete cascade on update cascade;

commit;
