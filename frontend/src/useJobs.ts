import { useCallback, useEffect, useRef, useState } from "react";
import { api, type Job } from "./api";

/** Poll /api/jobs: every second while anything runs, every 4 s otherwise. */
export function useJobs(onFinished: (job: Job) => void) {
  const [jobs, setJobs] = useState<Job[]>([]);
  const previous = useRef<Map<string, Job["status"]>>(new Map());
  const finishedRef = useRef(onFinished);
  finishedRef.current = onFinished;
  const timer = useRef<number | undefined>(undefined);

  const refresh = useCallback(async () => {
    window.clearTimeout(timer.current);
    let running = false;
    try {
      const list = await api.jobs();
      for (const job of list) {
        const before = previous.current.get(job.id);
        if (before === "running" && job.status !== "running") finishedRef.current(job);
        previous.current.set(job.id, job.status);
      }
      running = list.some((j) => j.status === "running");
      setJobs(list);
    } catch {
      // The server may be restarting; keep polling.
    }
    timer.current = window.setTimeout(refresh, running ? 1000 : 4000);
  }, []);

  useEffect(() => {
    refresh();
    return () => window.clearTimeout(timer.current);
  }, [refresh]);

  const track = useCallback(
    (job: Job | null | undefined) => {
      // A job this client started is "running" to it, whatever its start reply said: the server starts the job's
      // thread before it writes that reply, so a job of a second or less can already be "done" there, and recorded
      // as such it would never be seen to finish, its results never opened (the Linux ARM64 sweep at 58fb1445: an
      // aff4 check of 0 s whose tab did not open). The next poll sees it done and reports it once.
      if (job) previous.current.set(job.id, "running");
      refresh();
    },
    [refresh],
  );

  return { jobs, refresh, track, setJobs };
}
