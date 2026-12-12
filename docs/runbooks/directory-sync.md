# Runbook: directory sync

An Enterprise tenant links the directory its identity provider provisions
through the broker (WorkOS Directory Sync). Every minute the worker reads
the broker's Events API from the stack's cursor (`pqr.dsync_cursor`),
routes each event to its tenant by directory (`pqr.dsync_routes()`), and
applies it to the tenant's mirror (`dsync_user`, `dsync_group`,
`dsync_member`). Each object keeps the time of the last event applied to
it, so late and repeated events change nothing. A person's role is the
highest one any of their groups maps to (`dsync_group_role`); someone in
no mapped group has no access. Every night the worker lists each directory
through the broker and repairs any difference (`dsync.drift` in the
tenant's audit chain).

Removing someone (the directory deleted or suspended them, or they left
every mapped group) ends their sessions and revokes the API keys they
made; the organisation's service keys stay. With a directory linked,
single sign-on still authenticates but provisions nobody, and the users
page refuses invites and role changes.

Linking: the owner presses "Link our directory" in Settings, Directory
sync. We list the directories of the organisation the tenant's single
sign-on connection belongs to, and link the active one; the first listing
seeds the mirror within a minute (job `dsync_compare`, key `seed:...`).
Then the owner maps groups to roles. A group mapped to owner waits for a
second owner's approval.

## Alarm: dsync-removals-paused

A tenant's directory took access from more than a fifth of its people at
once (and at least three). We stopped removing anyone for that tenant;
they keep their access. This is the risk "directory sync removes the wrong
people" in the plan.

1. `scripts/run-task.sh admin` and, in `psql` as the master user:
   `SELECT * FROM pqr.dsync_paused()` as the service, or look at the
   tenant's Settings, Directory sync page through staff support: it lists
   who is held and why.
2. Call the tenant's owners. Usually one of:
   - a group mapped to a role was deleted or renamed at the identity
     provider, or the provider's sync scope was narrowed by mistake: they
     fix it there, and the people it gives a role again leave the hold by
     themselves on the next event;
   - the removals are real (a reorganisation, a divestment): an owner
     presses "Apply these removals and resume".
3. We do not apply held removals on a tenant's behalf except on its
   owner's written request, recorded in the ticket.

## Alarm: dsync-drift

A directory differed from our mirror two nights running: events are being
lost. Each night's repair is in the tenant's audit chain as `dsync.drift`.

1. Check the broker's status page and our worker's log for `dsync` errors.
2. Check the cursor moves: `SELECT after, polled_at, applied FROM
   pqr.dsync_cursor` (as the service). If it is stuck on one event, the log
   names it; an event we cannot read is skipped and logged, so a stuck
   cursor is an error reaching the broker.
3. If the broker lost events, tell the account team at WorkOS. The nightly
   repair keeps tenants within a day of their directory meanwhile.

## Alarm: dsync-poll-stopped

No poll for ten minutes: directory changes are not reaching us, so the
five-minute promise (T-2) is broken. Look at the worker's log for
`dsync_poll`: a 401 from the broker means the API key in the `pqr-app`
secret (`workos_api_key`) was rotated or revoked; a timeout means the
broker or our egress is down. Once fixed, the next poll catches up from
the cursor; nothing is lost.

## Alarm: dsync-tenant-failures

One tenant's events failed to apply twice and were skipped so the others
could go on; the log names the tenant and the error. Tonight's comparison
repairs the tenant's mirror. If it recurs, fix the cause (usually a
constraint the data broke) and run the comparison for that tenant at once:
queue a `dsync_compare` job with `{"tenant": "..."}`.

## A customer asks why someone lost access

The tenant's audit chain has a `dsync.deprovision` record for each person,
with the reason (inactive in the directory, deleted in the directory, no
group grants a role, address outside the verified domains, directory
deleted). The owner downloads it from Settings, Audit log.
