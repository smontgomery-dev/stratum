# Backups of Stratum itself, off the server

`./stratumctl backup` saves the database, the key that decrypts device sign-ins and the Stratum Sensor identity into `./backups` on the server ([README](../README.md#upgrade-back-up-and-restore)). That protects against a bad upgrade. It does not protect against losing the server. **Off-box copies** do: every scheduled backup is encrypted and copied to a place outside the server, and the newest copy is regularly downloaded, decrypted and restored as a test.

This is for Docker Compose installations. It is off until you choose a destination.

## Turn it on

Run one of these on the Stratum server, in the install folder:

```sh
# A bucket: Amazon S3, or anything with its API (Backblaze B2, Cloudflare R2, Wasabi, MinIO)
sudo ./stratumctl backup offsite s3 BUCKET/FOLDER --region eu-west-1
sudo ./stratumctl backup offsite s3 BUCKET/FOLDER --endpoint https://s3.us-west-004.backblazeb2.com

# A server or NAS with SFTP
sudo ./stratumctl backup offsite sftp backup@nas.example.net/volume1/stratum
sudo ./stratumctl backup offsite sftp backup@nas.example.net:2222/stratum --password

# A folder mounted from another machine (NFS, SMB)
sudo ./stratumctl backup offsite folder /mnt/nas/stratum
```

The command then:

1. **Asks for the sign-in.** A bucket's access key and secret are typed into the terminal, hidden. For SFTP, Stratum shows the server's host key fingerprint for you to compare, then makes its own key and shows the line to add to `~/.ssh/authorized_keys` on the server (or asks for a password with `--password`).
2. **Makes the passphrase and shows it once.** Write it down somewhere that is not this server. It is the only thing that opens the copies.
3. **Tests the destination** with a small encrypted file: sent, listed, downloaded, opened and removed. A destination that fails is not kept.
4. **Turns on the daily schedule** if it was off, takes a backup and sends the first copy.

Give the bucket key only what it needs: list, read, write and delete in that one bucket or folder.

## What happens afterwards

- Each scheduled backup (every 24 hours, `./stratumctl backup schedule on --every HOURS`) is encrypted on the server and copied out. A copy that fails is tried again every 30 minutes.
- The 30 newest copies are kept at the destination (`STRATUM_OFFSITE_KEEP` in `.env`). Local retention is separate (`--keep`).
- Every 7 days (`STRATUM_OFFSITE_CHECK_DAYS`) the newest copy is **downloaded and decrypted, its checksums are compared, and with the built-in database it is restored into a throwaway copy**: migrations, row counts and the key that decrypts a stored sign-in are checked. With PostgreSQL the scheduled check stops after the checksums; run `./stratumctl backup offsite verify` for the full restore, which starts a throwaway PostgreSQL for it.
- **Health** in the console shows a finding to platform administrators when the schedule stopped, a backup failed, no copy left the server lately or a restore check failed. While everything works it shows nothing. `./stratumctl doctor` reports the same.

```sh
./stratumctl backup offsite status       # destination, last copy, last restore check
./stratumctl backup offsite now          # back up and copy out now
./stratumctl backup offsite list         # copies at the destination
./stratumctl backup offsite verify       # download, decrypt and restore the newest copy as a test
./stratumctl backup offsite passphrase   # show the passphrase again
./stratumctl backup offsite off          # stop copying; existing copies stay
```

## Bring Stratum back on a new server

You need the destination, its sign-in and the passphrase.

1. Install Stratum on the new server ([install.md](install.md)). Keep it away from your switches' networks until step 5, so two servers never poll the same devices.
2. Put the passphrase into `.env` as `STRATUM_OFFSITE_PASSPHRASE=…`, then set the destination again with `./stratumctl backup offsite s3|sftp|folder … --connect-only`. Because a passphrase is there, none is made, and `--connect-only` tests the destination without sending the new server's empty backup there.
3. `./stratumctl backup offsite fetch` downloads and decrypts the newest copy into `./backups` and prints its name (`fetch NAME` for an older one from `backup offsite list`).
4. The backup holds the old `.env`. Copy `STRATUM_KEY` from `backups/NAME/env` into the new `.env`: a restore is refused while the keys differ.
5. `./stratumctl restore NAME`. A backup restores onto the release it was taken on; `--with-code` moves the code there too.

## What a copy is

One file per backup, `stratum-NAME.sbk`: a tar archive of the backup folder, encrypted in 1 MiB chunks with AES-256-GCM. The key comes from the passphrase with scrypt. A copy that was cut short, changed, or had parts swapped or removed does not open at all. The exact layout is at the top of `backup_offsite.py`, so a copy can be read without Stratum.

The passphrase, the bucket secret and the SFTP key live in `.env` on the server, like every other secret of the installation. They are never passed as command arguments or written to a log, and the status shown in the console holds times and outcomes only.

## Limits

- The server can delete its own copies, which it needs for retention. Someone who takes over the server can delete them too. Turn on **versioning or object lock** on the bucket, or snapshots on the NAS, so deleted copies can be brought back.
- The passphrase is on the server. A copy protects against a lost or stolen destination, not against a stolen server.
- Losing the passphrase loses the copies. Nobody can recover it.
- A file larger than 64 MiB goes to a bucket in parts; the largest copy is about 640 GB.
- Kubernetes and plain `docker run` installations are not covered: copy the database dump and key yourself ([README, Recovery](../README.md#recovery)).
- Tested against a bucket, an SFTP server and a folder that run inside the tests, and against the signature examples Amazon publishes. Not yet run against a real provider.
