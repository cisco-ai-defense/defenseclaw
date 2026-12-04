import { OS_IDS, supportMatrix } from '@/data/support-matrix';
import styles from './support-matrix.module.css';

// Operating systems and architectures, and the package of each edition.
export function PlatformTable() {
  return (
    <div className={`not-prose ${styles.matrix}`}>
      <div className={styles.tableWrapAlways}>
        <table className={styles.table}>
          <caption className={styles.srOnly}>Platforms, architectures and the package of each edition</caption>
          <thead>
            <tr>
              <th scope="col">OS</th>
              <th scope="col">Architectures</th>
              <th scope="col">Open source runs on</th>
              <th scope="col">Enterprise package</th>
            </tr>
          </thead>
          <tbody>
            {OS_IDS.map((os) => {
              const p = supportMatrix.platforms[os];
              return (
                <tr key={os}>
                  <th scope="row">{p.label}</th>
                  <td>{p.arch}</td>
                  <td>{p.ossRunsOn}</td>
                  <td>{p.enterprisePackage}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
