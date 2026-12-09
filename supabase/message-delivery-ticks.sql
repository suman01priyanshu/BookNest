-- BookNest: delivery receipts for WhatsApp-style message ticks
-- Run once in Supabase Dashboard -> SQL Editor -> New query.

alter table public.messages
  add column if not exists delivered_at timestamptz;

create or replace function public.booknest_mark_delivered(p_message_id uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  update public.messages m
  set delivered_at = coalesce(m.delivered_at, now())
  where m.id = p_message_id
    and m.sender_id <> auth.uid()
    and public.booknest_is_member(m.conversation_id);
end;
$$;

revoke all on function public.booknest_mark_delivered(uuid) from public;
grant execute on function public.booknest_mark_delivered(uuid) to authenticated;
