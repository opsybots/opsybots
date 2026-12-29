// SPDX-License-Identifier: Apache-2.0

/**
 * /practices when no agent has reported any check yet. `behind` is set when an agent is KNOWN to be
 * behind the latest version: `latest` is that version, and `current` the one version those agents
 * share, or null when they span several (outdatedVersion, lib/fleet/upgrade-notice.ts).
 */
export function PracticesUnavailable({
  behind,
}: {
  behind: { current: string | null; latest: string } | null;
}) {
  const version = behind?.latest ?? "the current release";
  return (
    <section className="rounded-2xl border border-line bg-surface p-5 shadow-xs">
      <h2 className="text-sm font-bold tracking-tight text-fg">Best Practices</h2>
      <p className="mt-2 text-sm text-fg-muted">
        Best-practice status needs agent {version} or later.
        {behind?.current ? ` Your agents are on ${behind.current}.` : null}
      </p>
      <p className="mt-2 text-xs text-fg-faint">
        Until then the agents report what is wrong but not what passed, so this page cannot say
        which practices have no gaps. Upgrading your agents fills it in on their next scan.
      </p>
    </section>
  );
}
