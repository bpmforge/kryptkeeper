// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codeinventory

import (
	"context"
	"errors"
	"time"

	"kryptkeeper/internal/codefetch"
	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/gitprovider"
)

// outcome is how one job ended. record is set only for a fully successful
// scan, the only kind a later run may skip against.
type outcome struct {
	fin    FinishInput
	record bool
}

func failed(class string, c JobCounts, commit string) outcome {
	return outcome{fin: FinishInput{Status: JobFailed, ErrorClass: class, Commit: commit, Counts: c}}
}

// process runs one claimed job and always finishes it, with a context that
// outlives shutdown so a cancelled scan is not left "running".
func (s *Scheduler) process(ctx context.Context, job Job) {
	out := s.execute(ctx, job)
	fctx := context.WithoutCancel(ctx)
	now := s.Now()
	if out.record {
		if err := s.Connections.RecordScheduledScan(fctx, job.Tenant, job.ConnectionID, job.Repo, out.fin.SourceID,
			out.fin.Commit, out.fin.ScannerVersion, out.fin.RulesetVersion, now); err != nil {
			s.Log.Warn("scheduled scan not recorded", "job", job.ID, "error", err)
		}
	}
	if err := s.Jobs.Finish(fctx, job.Tenant, job.ID, out.fin, now); err != nil {
		s.Log.Warn("code scan job not finished", "job", job.ID, "error", err)
		return
	}
	s.Log.Info("code scan job finished", "job", job.ID, "status", out.fin.Status, "class", out.fin.ErrorClass)
}

func (s *Scheduler) execute(ctx context.Context, job Job) outcome {
	conn, err := s.Connections.Get(ctx, job.Tenant, job.ConnectionID)
	if err != nil {
		return failed(cryptoinventory.ClassInvalidSource, JobCounts{}, "")
	}
	// A scheduled job carries its jitter in queued_at; Scan now queues at the
	// current time and so waits for nothing.
	if at, err := time.Parse(scanTimeFormat, job.QueuedAt); err == nil {
		if d := at.Sub(s.Now()); d > 0 {
			if err := s.Sleep(ctx, d); err != nil {
				return failed(errorClassOf(err), JobCounts{}, "")
			}
		}
	}
	links, err := s.Connections.ListRepos(ctx, conn.Tenant, conn.ID)
	if err != nil {
		return failed(cryptoinventory.ClassInternal, JobCounts{}, "")
	}
	var link *RepoLink
	for i := range links {
		if links[i].RepoFullName == job.Repo {
			link = &links[i]
		}
	}
	if link == nil || link.DefaultBranch == "" {
		return failed(cryptoinventory.ClassInvalidSource, JobCounts{}, "")
	}
	identity, err := repositoryIdentity(conn, job.Repo)
	if err != nil {
		return failed(cryptoinventory.ClassInvalidSource, JobCounts{}, "")
	}

	token, err := s.Tokens(ctx, conn)
	if err != nil {
		// The resolver's text is not logged: it may name the credential.
		return failed(cryptoinventory.ClassCredential, JobCounts{}, "")
	}
	client, err := s.Providers(conn, token)
	if err != nil {
		return failed(cryptoinventory.ClassInvalidSource, JobCounts{}, "")
	}
	fail := func(err error, c JobCounts, commit string) outcome {
		err = scrub(err, token)
		class := errorClassOf(err)
		s.Log.Warn("code scan job failed", "job", job.ID, "class", class, "error", err)
		return failed(class, c, commit)
	}

	head, err := client.HeadCommit(ctx, job.Repo, link.DefaultBranch)
	if errors.Is(err, gitprovider.ErrEmptyRepository) {
		return outcome{fin: FinishInput{Status: JobUnchanged, SourceID: link.SourceID}}
	}
	if err != nil {
		return fail(err, JobCounts{}, "")
	}
	set := s.Settings
	if head == link.LastScheduledCommit && set.ScannerVersion != "" && set.RulesetVersion != "" &&
		set.ScannerVersion == link.LastScannerVersion && set.RulesetVersion == link.LastRulesetVersion {
		return outcome{record: true, fin: FinishInput{Status: JobUnchanged, Commit: head, SourceID: link.SourceID,
			ScannerVersion: link.LastScannerVersion, RulesetVersion: link.LastRulesetVersion}}
	}

	body, err := client.Archive(ctx, job.Repo, head)
	if err != nil {
		return fail(err, JobCounts{}, head)
	}
	defer func() { _ = body.Close() }()
	track := &trackReader{r: body}
	mods := startModuleCounter()
	res, st, runErr := s.Runner.Scan(ctx, job.ID, mods.tee(track), codefetch.DefaultLimits())
	st.Submodules = mods.finish()
	counts := JobCounts{Files: int64(st.Files), Bytes: st.Bytes, SkippedLinks: st.SkippedLinks, SkippedSpecial: st.SkippedSpecial,
		SkippedLarge: st.SkippedLarge, Submodules: st.Submodules, LFSPointers: st.LFSPointers}
	if runErr != nil {
		// A stream failure inside the unpacker is wrapped as unpack_failed;
		// the provider's own error says what really happened.
		if track.err != nil && errors.Is(runErr, track.err) && errorClassOf(runErr) == codefetch.ClassUnpack {
			runErr = track.err
		}
		return fail(runErr, counts, head)
	}

	in, err := scanInputFromResult(res, fetched{
		Tenant: job.Tenant, Repository: identity, Commit: head, Branch: link.DefaultBranch,
		// Content the scanner never saw proves nothing about its findings.
		Partial: st.SkippedLarge > 0, At: s.Now(),
	})
	if err != nil {
		return fail(&codefetch.RunError{Class: ClassBadResult, Err: err}, counts, head)
	}
	rec, err := s.Ingest.Ingest(ctx, in)
	if err != nil {
		return fail(err, counts, head)
	}
	counts.Findings = len(in.Findings)
	fin := FinishInput{Status: JobOK, Commit: head, SourceID: rec.SourceID, Counts: counts,
		ScannerVersion: res.ScannerVersion, RulesetVersion: res.RulesetVersion}
	if in.Partial {
		fin.Status = JobPartial
		return outcome{fin: fin}
	}
	return outcome{fin: fin, record: true}
}
