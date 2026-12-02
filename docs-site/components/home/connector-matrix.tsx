import Link from 'next/link';
import { Check, CircleDashed, Minus } from 'lucide-react';
import { ConnectorBrand } from '@/components/connector-brand';
import { connectorById } from '@/data/support-matrix';
import { HOME_TILES, type OsStatus } from './home-data';
import styles from './home.module.css';

// Connectors by OS for the landing page. Statuses come from home-data.ts,
// which reads data/support-matrix.ts (and the Claude Cowork row of the
// support matrix page); nothing here sets or changes a status.

const OS_COLUMNS = [
  ['linux', 'Linux'],
  ['macos', 'macOS'],
  ['windows', 'Windows'],
] as const;

const STATUS_TEXT: Record<OsStatus, string> = {
  supported: 'Supported',
  preview: 'Preview',
  unsupported: 'Not supported',
};

function StatusIcon({ status }: { status: OsStatus }) {
  if (status === 'supported') return <Check aria-hidden />;
  if (status === 'preview') return <CircleDashed aria-hidden />;
  return <Minus aria-hidden />;
}

function integrationFor(id: string): string {
  if (id === 'cowork') return 'Claude Code hooks';
  return connectorById(id)?.integration ?? 'Native hooks';
}

export function connectorSummary() {
  const everywhere = HOME_TILES.filter((tile) => OS_COLUMNS.every(([os]) => tile.os[os] === 'supported')).length;
  return { everywhere, total: HOME_TILES.length };
}

/** Matrix of every landing-page agent by operating system, with how DefenseClaw connects to it. */
export function ConnectorMatrix() {
  return (
    <div className={styles.matrixWrap}>
      <table className={styles.matrix}>
        <caption className={styles.srOnly}>
          Supported AI agents by operating system, for the open-source per-user install
        </caption>
        <thead>
          <tr>
            <th scope="col">Agent</th>
            {OS_COLUMNS.map(([os, label]) => (
              <th key={os} scope="col" className={styles.matrixOs}>
                {label}
              </th>
            ))}
            <th scope="col" className={styles.matrixHow}>
              Connects through
            </th>
          </tr>
        </thead>
        <tbody>
          {HOME_TILES.map((tile) => (
            <tr key={tile.id}>
              <th scope="row">
                <Link href={`/docs/connectors/${tile.id}`} className={styles.matrixAgent}>
                  <ConnectorBrand id={tile.id} />
                  <span>{tile.label}</span>
                </Link>
              </th>
              {OS_COLUMNS.map(([os, label]) => {
                const status = tile.os[os];
                return (
                  <td
                    key={os}
                    className={styles.matrixCell}
                    data-status={status}
                    title={os === 'windows' && status !== 'supported' ? tile.windowsNote : `${tile.label} on ${label}: ${STATUS_TEXT[status]}`}
                  >
                    <span className={styles.matrixChip}>
                      <StatusIcon status={status} />
                      <span className={styles.matrixWord}>{STATUS_TEXT[status]}</span>
                      <span className={styles.srOnly}> on {label}</span>
                    </span>
                  </td>
                );
              })}
              <td className={styles.matrixHow}>{integrationFor(tile.id)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function ConnectorLegend() {
  return (
    <p className={styles.legend}>
      <span data-status="supported"><Check aria-hidden /> Supported</span>
      <span data-status="preview"><CircleDashed aria-hidden /> Preview</span>
      <span data-status="unsupported"><Minus aria-hidden /> Not supported</span>
    </p>
  );
}
