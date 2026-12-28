# vIDM group sync

Adds AD groups to one group DN in the sync settings of a VMware Identity Manager directory. Written for vIDM 3.3.7.

It finds each group by name under the group DN, ticks the new ones, saves once, runs one sync, and reports. Groups that are already there are skipped and listed in the report.

## Use

It needs Python 3 and nothing else. The account must be a System Domain administrator.

### Windows

Install Python 3 from [python.org](https://www.python.org/downloads/windows/) or with `winget install Python.Python.3.13`. Then, in PowerShell, from the folder that holds the tool:

```powershell
$env:VIDM_PASSWORD = '...'      # or leave it out and type the password when asked

# Check the login first: changes nothing
py vidm_add_groups.py --host vidm.example.com --username admin --check

# Dry run: changes nothing, shows what would happen
py vidm_add_groups.py --host vidm.example.com --username admin GROUP-A GROUP-B
py vidm_add_groups.py --host vidm.example.com --username admin --file groups.txt

# Save and sync
py vidm_add_groups.py --host vidm.example.com --username admin --file groups.txt --apply
```

- If `py` is not found, use `python` in its place.
- In Command Prompt, set the password with `set VIDM_PASSWORD=...` instead. The other commands are the same.
- The password stays set until the window is closed. To remove it sooner: `Remove-Item Env:VIDM_PASSWORD`.
- Put quotes around a group name that contains spaces: `"Group With Spaces"`.
- The exit code is in `$LASTEXITCODE` (PowerShell) or `%ERRORLEVEL%` (Command Prompt).
- `groups.txt` can be saved from Notepad or written by PowerShell: UTF-8, with or without a BOM, and UTF-16 are all read.
- Python on Windows trusts the certificates in the Windows certificate store. If the company's CA is installed there, `--ca-bundle` is not needed.

### macOS and Linux

```sh
export VIDM_PASSWORD='...'      # or leave it out and type the password when asked

# Check the login first: changes nothing
./vidm_add_groups.py --host vidm.example.com --username admin --check

# Dry run: changes nothing, shows what would happen
./vidm_add_groups.py --host vidm.example.com --username admin GROUP-A GROUP-B
./vidm_add_groups.py --host vidm.example.com --username admin --file groups.txt

# Save and sync
./vidm_add_groups.py --host vidm.example.com --username admin --file groups.txt --apply
```

### Options

`groups.txt` holds one group name per line. Names must match exactly; upper and lower case do not matter.

| Option | Meaning |
|---|---|
| `--directory` | Directory name. Default `Philip Morris AD` |
| `--ou` | Name of the OU whose group DN gets the groups. Default `Security` |
| `--base-dn` | The full group DN, if `--ou` does not identify exactly one |
| `--check` | Only check that the login works and the directory is found, then exit. Exit code 0 if both are fine, 2 if not |
| `--apply` | Save and sync. Without it, the run is a dry run |
| `--no-sync` | With `--apply`: save only |
| `--workers N` | Group searches to run at the same time. Default 8. Use 1 to search one by one |
| `--timeout N` | Seconds to wait for vIDM to answer one request. Default 60. Raise it if the save of a large profile times out |
| `--sync-timeout N` | Seconds to wait for the sync to finish. Default 1800 |
| `--ignore-safeguards` | Let the sync run even if vIDM's sync safeguards would stop it |
| `--trust-profile` | Save even when the selected-group counts in the profile cannot be confirmed (see Safety) |
| `--dump` | Also save vIDM's raw answers in `out/` |
| `--out` | Folder for backups and dumps. Default `out` |
| `--restore FILE --apply` | Put a saved sync profile back |
| `--ca-bundle FILE`, `--insecure` | For a vIDM certificate that this machine does not trust |

## What happens to each name

| In the report | Meaning |
|---|---|
| Added / Would add | Found under the group DN and not yet selected |
| Skipped, already in this group DN | Already selected. Nothing to do |
| Skipped, belongs to another group DN | The group sits in an OU that is its own group DN in vIDM, such as the PAM OU inside the Security OU. It is never added to the outer one. The report says whether it is selected there |
| Not found | No group with exactly this name under the group DN |
| Skipped, more than one group has this name | Listed with their DNs, none added |

The exit code is 0 when every name was added or already there, 1 when some names were skipped for another reason, and 2 on an error.

## Removing groups

`--remove-all-except TEXT` deselects every group under the group DN whose name contains none of the texts. Repeat it for more texts. Upper and lower case do not matter. Only the group's own name is compared, not the OUs in its DN.

```
# Dry run: writes out/keep-*.txt and out/remove-*.txt, changes nothing
./vidm_add_groups.py --host vidm.example.com --username admin --dump \
    --remove-all-except "Cloud User" --remove-all-except CloudUser

# Save without syncing, check the console, then sync
./vidm_add_groups.py --host vidm.example.com --username admin \
    --remove-all-except "Cloud User" --remove-all-except CloudUser --apply --no-sync
```

- Only the one group DN changes. Other group DNs, such as the PAM OU, are sent back as they were.
- If the profile lists every selected group, the list is cut down to the ones to keep. `out/remove-*.txt` names the rest.
- If the profile ticks the whole group DN instead, the tool clears that tick and lists the groups to keep, which it finds by searching for each text. A group that the search misses will be removed, so check `out/keep-*.txt`. A search that returns 1000 groups may be cut short, and stops `--apply`. `--trust-profile` does not override that.
- It refuses to save when nothing would be kept, when vIDM states more selected groups than it lists, or while a sync is running.
- After the save it reads the profile again. If the group DN does not hold exactly the keep list, or anything else changed, it stops before the sync and prints the restore command.
- The groups leave vIDM, with their entitlements, only when a sync runs. A removal this large can trip vIDM's sync safeguards: `--ignore-safeguards` lets it through. It can also take longer than `--sync-timeout`.

## Safety

- A dry run only reads. It writes the profile it would save to `out/planned-profile-*.json`.
- `--apply` first writes the current profile to `out/profile-backup-*.json`.
- Before saving, the tool compares the number of selected groups that vIDM states for each group DN with the number it lists. If they differ, or vIDM states no number, it refuses to save, because sending back a partial list could deselect the rest. The report prints these numbers: compare them with the console. `--trust-profile` overrides the refusal.
- The save sends the whole profile back with the new groups added, so no other selection changes.
- After the save, the tool reads the profile again. If a group DN was added or removed, any group that was selected is no longer selected, or a new group is missing, it stops before the sync and prints the restore command.
- The sync is started once, after the save, and only if something was added. The tool waits until it is no longer running and prints the number of alerts. It cannot tell whether the sync succeeded: check the sync log in the console.

## Not yet proven on a real vIDM

Login, the directory list and the sync use calls that the Aria workflows already make against this vIDM. The rest is assumed until the first run:

- the addresses for reading and saving the sync profile and for the group search, which come from the same workflow code but are not used there
- the JSON layout of the sync profile and of the group search answer
- that saving the full profile keeps every existing selection

So for the first run:

1. Run with `--check` to confirm the account and the directory name.
2. Run a dry run with `--dump` and one known group name.
3. Check that the report is right, and that `out/planned-profile-*.json` differs from `out/profile-*.json` only by the new group.
4. Then run with `--apply --no-sync`, check the sync settings in the console, and sync.

If the dry run stops with an error about the profile layout, the dumped files show what vIDM really returns.

## Tests

```
py -m unittest discover tests         # Windows
python3 -m unittest discover tests    # macOS and Linux
```

They run against a small imitation of vIDM, so they check the tool's logic, not vIDM's behaviour.
