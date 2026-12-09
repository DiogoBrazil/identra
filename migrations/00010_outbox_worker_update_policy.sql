-- +goose Up
-- The delivery worker runs with identra.global_notify and could read realm-scoped jobs, but the
-- isolation policy's WITH CHECK only accepted realm rows under that realm's scope, so claiming or
-- marking them sent failed and realm e-mails (password reset, verification) were never delivered.
-- Permissive policies are OR-ed per command: this one lets only the worker update any job, while
-- inserts keep requiring the job's own realm scope.
CREATE POLICY notification_outbox_worker_update ON notification_outbox
    FOR UPDATE
    USING (current_setting('identra.global_notify', true) = 'true')
    WITH CHECK (current_setting('identra.global_notify', true) = 'true');

-- +goose Down
DROP POLICY IF EXISTS notification_outbox_worker_update ON notification_outbox;
