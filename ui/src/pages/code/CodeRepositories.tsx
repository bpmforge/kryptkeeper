import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { formatWhen, relativeTime } from "../../lib/cryptoEstate";
import { scrollableProps } from "../../lib/scrollable";
import { Badge, Panel, StateMessage } from "../../components/ui";
import { PageHeader } from "../../components/PageHeader";
import { EmptyState } from "../../components/EmptyState";
import { CryptoError } from "../../components/CryptoBadges";
import { codeApi, type CodeRepositoryInfo } from "./codeApi";
import { codeRepoPath, shortCommit } from "./codeLinks";
import { SeverityChips } from "./SeverityChips";
import { ScanMode } from "./ScanMode";
import ConnectionsTab from "./ConnectionsTab";
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "../../components/ui/tabs";

function ProfileNote({ r }: { r: CodeRepositoryInfo }) {
  if (!r.profile_differs) return null;
  return (
    <div className="mt-1 text-xs text-muted-foreground">
      Profile differs: last scan used {r.last_scan?.profile || "another profile"}
      , policy profile is {r.tenant_profile || "different"}.
    </div>
  );
}

function RepoName({ r }: { r: CodeRepositoryInfo }) {
  return (
    <Link
      to={codeRepoPath(r.id ?? "")}
      className="font-medium text-primary hover:underline"
    >
      {r.repository}
    </Link>
  );
}

function RepositoriesTab() {
  const list = useQuery({
    queryKey: ["code-repositories"],
    queryFn: () => codeApi.repositories(),
    retry: false,
  });
  const repos = list.data?.data ?? [];

  return (
    <div className="space-y-6 pt-4">
      {list.isLoading ? (
        <StateMessage title="Loading" message="Fetching repositories…" />
      ) : list.error ? (
        <CryptoError error={list.error} onRetry={() => list.refetch()} />
      ) : repos.length === 0 ? (
        <EmptyState
          title="No repositories scanned yet"
          description="Upload a scan with: kryptkeeper-scan code . --upload --hub URL. Set KRYPTKEEPER_SCAN_API_KEY to an API key minted with the role code-scanner."
        />
      ) : (
        <Panel title="Repositories">
          <div
            className="overflow-x-auto max-md:hidden"
            {...scrollableProps}
          >
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Scanned repositories</caption>
              <thead className="text-xs uppercase tracking-wide text-muted-foreground">
                <tr>
                  {[
                    "Repository",
                    "Last scan",
                    "Commit",
                    "Ref",
                    "Findings",
                    "Quantum-vulnerable",
                    "Scan mode",
                  ].map((c) => (
                    <th key={c} scope="col" className="pb-2 pr-4">
                      {c}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {repos.map((r) => (
                  <tr key={r.id} className="border-t border-border align-top">
                    <td className="py-2 pr-4">
                      <RepoName r={r} />
                      <ProfileNote r={r} />
                    </td>
                    <td className="py-2 pr-4">
                      <span title={formatWhen(r.last_scan?.created_at)}>
                        {relativeTime(r.last_scan?.created_at)}
                      </span>
                    </td>
                    <td className="py-2 pr-4 font-mono text-xs">
                      {shortCommit(r.last_scan?.commit)}
                    </td>
                    <td className="py-2 pr-4">{r.last_scan?.ref}</td>
                    <td className="py-2 pr-4">
                      <SeverityChips counts={r.counts} />
                    </td>
                    <td className="py-2 pr-4">{r.quantum_vulnerable ?? 0}</td>
                    <td className="py-2 pr-4">
                      <ScanMode r={r} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <ul
            data-testid="code-repository-cards"
            className="space-y-3 md:hidden"
            aria-label="Scanned repositories"
          >
            {repos.map((r) => (
              <li
                key={r.id}
                className="space-y-1.5 rounded-xl border border-border p-3 text-sm"
              >
                <RepoName r={r} />
                <div className="text-xs text-muted-foreground">
                  {relativeTime(r.last_scan?.created_at)} ·{" "}
                  <span className="font-mono">
                    {shortCommit(r.last_scan?.commit)}
                  </span>{" "}
                  · {r.last_scan?.ref}
                </div>
                <SeverityChips counts={r.counts} />
                <div className="text-xs">
                  Quantum-vulnerable usages:{" "}
                  <Badge>{r.quantum_vulnerable ?? 0}</Badge>
                </div>
                <ScanMode r={r} />
                <ProfileNote r={r} />
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </div>
  );
}

export default function CodeRepositories() {
  return (
    <div className="space-y-6 p-6">
      <PageHeader
        eyebrow="Crypto estate"
        title="Code"
        description="Cryptography found in source repositories by code scans. The hub keeps findings and locations, never source text."
      />
      <Tabs defaultValue="repositories">
        <TabsList className="group-data-horizontal/tabs:h-9">
          <TabsTrigger value="repositories" className="h-full flex-none px-3 py-1">
            Repositories
          </TabsTrigger>
          <TabsTrigger value="connections" className="h-full flex-none px-3 py-1">
            Connections
          </TabsTrigger>
        </TabsList>
        <TabsContent value="repositories">
          <RepositoriesTab />
        </TabsContent>
        <TabsContent value="connections">
          <ConnectionsTab />
        </TabsContent>
      </Tabs>
    </div>
  );
}
