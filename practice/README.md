# Recipe Box practice audit

This directory contains a tool-generated example for local practice. The test results apply only to this example. The starter files in the parent directory remain separate.

## Run the example

From this directory, use Python 3.10 or newer.

On Windows, run `py run_practice.py` in PowerShell. On macOS or Linux, run `python3 run_practice.py`.

The runner creates a local .venv and installs the packages in requirements.txt using pip. It runs 11 tests followed by a request-by-request audit. Both use temporary SQLite databases and disposable accounts. No live server, existing recipe database or personal credentials are needed.

If you already have the dependencies installed, run these commands from this directory.

```sh
python -m unittest -v test_api
python check_access.py
```

## Read the results

Compare the output with [the sample run](PRACTICE-RESULTS.txt). Each rejected write is followed by a new owner read and a comparison of the SQLite rows. The script also checks which fields the admin view returns. A successful run covers only the listed cases.

To trace one edit, start with update_recipe in app.py, follow owner_required in access.py and then inspect login_required. Use the tests to see when each check runs.

## Keep separate records

[The blank worksheet](AUDIT-TEMPLATE.md) is for recording independent observations from your own app. Keep credentials, signing keys, tokens, hashes, emails and private recipe data out of the notes and Git history.
