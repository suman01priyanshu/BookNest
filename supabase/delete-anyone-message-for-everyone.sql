-- BookNest: allow either participant to delete any message for everyone.
-- Also allow either participant to remove media attached to messages in their shared conversation.
-- Run this once in Supabase Dashboard -> SQL Editor.

drop policy if exists "Senders can delete their own messages" on public.messages;
drop policy if exists "Conversation members can delete messages for everyone" on public.messages;
create policy "Conversation members can delete messages for everyone"
on public.messages
for delete to authenticated
using (public.booknest_is_member(conversation_id));

drop policy if exists "Uploaders can delete their own BookNest media" on storage.objects;
drop policy if exists "Conversation members can delete BookNest media" on storage.objects;
create policy "Conversation members can delete BookNest media"
on storage.objects
for delete to authenticated
using (
  bucket_id = 'booknest-media'
  and public.booknest_is_member(((storage.foldername(name))[1])::uuid)
);
