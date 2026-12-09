-- BookNest: restrict message editing to the first five minutes after sending.
-- Run once in Supabase Dashboard -> SQL Editor.

create or replace function public.booknest_edit_message(p_message_id uuid,p_body text)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if char_length(trim(p_body)) < 1 or char_length(p_body)>4000 then
    raise exception 'Message must be between 1 and 4000 characters';
  end if;

  update public.messages
  set body=p_body, edited_at=now()
  where id=p_message_id
    and sender_id=auth.uid()
    and created_at >= now() - interval '5 minutes'
    and public.booknest_is_member(conversation_id);

  if not found then
    raise exception 'Message can only be edited by its sender within 5 minutes of sending';
  end if;
end;
$$;

revoke all on function public.booknest_edit_message(uuid,text) from public;
grant execute on function public.booknest_edit_message(uuid,text) to authenticated;
