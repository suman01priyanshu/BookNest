// BookNest media retention.
// Deletes chat messages older than RETENTION_DAYS, or past their own expiry.
// Media files are removed from Storage first (through the Storage API), then the
// message rows are cleared or deleted. Text messages follow the same rule.
//
// Deploy:   supabase functions deploy media-retention --no-verify-jwt
// Secret:   supabase secrets set CRON_SECRET=<long random string>
// SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are provided to the function automatically.
// Called hourly by .github/workflows/media-retention.yml.
import { createClient } from 'npm:@supabase/supabase-js@2';

const BUCKET = 'booknest-media';
const RETENTION_DAYS = 7;
const BATCH_SIZE = 500;
const MAX_BATCHES_PER_RUN = 10;

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

Deno.serve(async (req) => {
  if (req.method !== 'POST') return json({ error: 'Method not allowed' }, 405);

  const secret = Deno.env.get('CRON_SECRET');
  if (!secret || req.headers.get('x-cron-secret') !== secret) {
    return json({ error: 'Unauthorized' }, 401);
  }

  const admin = createClient(
    Deno.env.get('SUPABASE_URL')!,
    Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!,
    { auth: { persistSession: false, autoRefreshToken: false } },
  );

  const now = new Date();
  const cutoff = new Date(now.getTime() - RETENTION_DAYS * 24 * 60 * 60 * 1000).toISOString();
  const nowIso = now.toISOString();

  const totals = { removed_files: 0, deleted_messages: 0, cleared_attachments: 0 };

  for (let batch = 0; batch < MAX_BATCHES_PER_RUN; batch++) {
    const { data: rows, error } = await admin
      .from('messages')
      .select('id, body, attachment_path')
      .not('attachment_path', 'is', null)
      .or(`created_at.lt.${cutoff},expires_at.lte.${nowIso}`)
      .limit(BATCH_SIZE);

    if (error) return json({ error: 'query failed: ' + error.message, ...totals }, 500);
    if (!rows || rows.length === 0) break;

    // 1) Remove the physical files first. If this fails, the rows stay and the
    //    next run retries, so nothing is left pointing at nothing.
    const paths = rows.map((r) => r.attachment_path as string);
    const { error: removeError } = await admin.storage.from(BUCKET).remove(paths);
    if (removeError) {
      return json({ error: 'storage remove failed: ' + removeError.message, ...totals }, 500);
    }
    totals.removed_files += paths.length;

    // 2) Then fix the rows. Media with no caption is deleted outright, because the
    //    schema requires a message to have a body or an attachment.
    const deleteIds = rows.filter((r) => !r.body).map((r) => r.id);
    const clearIds = rows.filter((r) => r.body).map((r) => r.id);

    if (deleteIds.length) {
      const { error: delError } = await admin.from('messages').delete().in('id', deleteIds);
      if (delError) return json({ error: 'delete failed: ' + delError.message, ...totals }, 500);
      totals.deleted_messages += deleteIds.length;
    }
    if (clearIds.length) {
      const { error: updError } = await admin
        .from('messages')
        .update({ attachment_path: null, attachment_type: null })
        .in('id', clearIds);
      if (updError) return json({ error: 'update failed: ' + updError.message, ...totals }, 500);
      totals.cleared_attachments += clearIds.length;
    }

    if (rows.length < BATCH_SIZE) break;
  }

  // 3) Text messages (and any row with no file left) past the cutoff or expiry.
  //    Rows that still point at a file are skipped here, so step 1 handles them first.
  for (let batch = 0; batch < MAX_BATCHES_PER_RUN; batch++) {
    const { data: rows, error } = await admin
      .from('messages')
      .select('id')
      .is('attachment_path', null)
      .or(`created_at.lt.${cutoff},expires_at.lte.${nowIso}`)
      .limit(BATCH_SIZE);

    if (error) return json({ error: 'text query failed: ' + error.message, ...totals }, 500);
    if (!rows || rows.length === 0) break;

    const ids = rows.map((r) => r.id as string);
    const { error: delError } = await admin.from('messages').delete().in('id', ids);
    if (delError) return json({ error: 'text delete failed: ' + delError.message, ...totals }, 500);
    totals.deleted_messages += ids.length;

    if (rows.length < BATCH_SIZE) break;
  }

  return json({ ok: true, ...totals });
});
