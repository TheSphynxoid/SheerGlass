-- The schedule (and timezone) a job's last_fire was counted under: a job
-- whose schedule changes starts afresh instead of firing for a time of
-- its old schedule.
ALTER TABLE job_state ADD COLUMN schedule TEXT NOT NULL DEFAULT '';
