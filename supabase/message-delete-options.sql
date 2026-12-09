-- BookNest: per-user "Delete for me" support.
-- "Delete for everyone" uses the existing sender-only DELETE policy on public.messages.
-- Run this once in Supabase Dashboard -> SQL Editor.

create table if not exists public.booknest_hidden_messages (
  message_id uuid not null references public.messages(id) on delete cascade,
  conversation_id uuid not null references public.conversations(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  hidden_at timestamptz not null default now(),
  primary key (message_id, user_id)
);

alter table public.booknest_hidden_messages enable row level security;

drop policy if exists "Users can view their hidden BookNest messages" on public.booknest_hidden_messages;
create policy "Users can view their hidden BookNest messages"
on public.booknest_hidden_messages
for select to authenticated
using (user_id = auth.uid());

drop policy if exists "Users can hide messages for themselves" on public.booknest_hidden_messages;
create policy "Users can hide messages for themselves"
on public.booknest_hidden_messages
for insert to authenticated
with check (
  user_id = auth.uid()
  and public.booknest_is_member(conversation_id)
  and exists (
    select 1 from public.messages m
    where m.id = message_id and m.conversation_id = booknest_hidden_messages.conversation_id
  )
);

drop policy if exists "Users can unhide messages for themselves" on public.booknest_hidden_messages;
create policy "Users can unhide messages for themselves"
on public.booknest_hidden_messages
for delete to authenticated
using (user_id = auth.uid());

grant select, insert, delete on public.booknest_hidden_messages to authenticated;
