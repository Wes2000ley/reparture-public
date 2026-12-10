# PostgreSQL reconstruction workload

This fixture puts the Fedora 45 PostgreSQL server, client, amcheck, and
their verified RPM dependencies into the disposable production root. The
server's cluster, configuration, and acknowledged-write ledger live under
/var/lib/pgsql on the production XFS filesystem. PostgreSQL runs under the
normal numeric postgres service account.

On the Fedora Linux host, after assembling and mounting the disposable guest's
production root, stage PostgreSQL before creating the production boot image:

~~~sh
bash fixtures/postgres-workload.sh stage "$work/source"
~~~

The stage command uses Fedora's configured repositories and performs a
signature-checked DNF transaction into that root. PostgreSQL 18 and its
dependencies currently add about 275 MiB to the installed guest and download
about 82 MiB of RPMs. DNF and its RPM database are build-time inputs. They are
not required during recovery.

In the guest, run a bounded write period and stop the server cleanly before
activating maintenance:

~~~sh
/usr/local/libexec/repart-postgres cycle 3 repart-fixture
~~~

The fixture prints one REPART_PG_ACK record per committed SQL transaction.
Each record contains a stable run ID, contiguous sequence number, and SHA-256
of its deterministic payload. PostgreSQL has fsync, synchronous_commit,
full-page writes, peer-only local authentication, no TCP listener, and data
page checksums enabled. The helper also confirms that the postmaster runs
under the numeric UID recorded for postgres in the production filesystem.

After maintenance recreates and restores the selected root filesystem, verify
the old commits, write additional commits to the restored generation, verify
the combined ledger, then stop PostgreSQL before shutting down the guest:

~~~sh
/usr/local/libexec/repart-postgres verify repart-fixture
/usr/local/libexec/repart-postgres exercise 3 repart-fixture
/usr/local/libexec/repart-postgres verify repart-fixture
/usr/local/libexec/repart-postgres stop
~~~

verify requires a contiguous ledger whose payload hashes match PostgreSQL's
own SHA-256 implementation. It checks the ledger's B-tree using amcheck,
stops PostgreSQL cleanly, verifies every data page with pg_checksums, and
starts the service again. cycle runs a write period, verifies it, and leaves
the server stopped.

An earlier fixture run in chrooted Fedora userspace verified 95 contiguous
rows after several server restarts. SQL hashes and amcheck passed, and
`pg_checksums` found zero errors across 955 files and 2,892 blocks. The
postmaster ran as the persisted numeric UID 26 and shut down cleanly. The
[validation record](../EVIDENCE.md) covers PostgreSQL verification in the
later full AL2023 reconstruction.
