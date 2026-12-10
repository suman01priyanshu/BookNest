-- BookNest media retention (7 days) and storage guard.
-- Run once in Supabase Dashboard -> SQL Editor, AFTER supabase/schema.sql.
-- Deletion itself runs from the media-retention Edge Function (see README).

-- The old expiry cleanup deleted storage.objects rows with SQL. That leaves the
-- physical files in the bucket, so it never freed any space. Remove it.
drop function if exists public.cleanup_expired_booknest_messages();

-- Bytes used by the media bucket, summed from each object's size metadata.
create or replace function public.booknest_media_usage_bytes()
returns bigint
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(sum((o.metadata->>'size')::bigint), 0)
  from storage.objects o
  where o.bucket_id = 'booknest-media';
$$;

-- Soft guard checked before every upload: allow it only while the bucket
-- stays under 900 MB. Supabase's own 1 GB free-plan limit is still the hard cap.
create or replace function public.booknest_media_quota_ok(p_bytes bigint)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select p_bytes is not null
     and p_bytes > 0
     and public.booknest_media_usage_bytes() + p_bytes <= 900::bigint * 1024 * 1024;
$$;

revoke all on function public.booknest_media_usage_bytes() from public, anon, authenticated;
revoke all on function public.booknest_media_quota_ok(bigint) from public, anon;
grant execute on function public.booknest_media_quota_ok(bigint) to authenticated;
