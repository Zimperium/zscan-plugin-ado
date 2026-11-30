# zscan-plugin-ado

## zScan Integration Script for Azure DevOps

This script can be used to upload mobile applications to Zimperium (zScan) to be scanned for vulnerabilities. Using this script simplifies integrating mobile application security testing into CI/CD process and enables detection and remediation of vulnerabilities earlier in the application SDLC.

For more information on zScan, please see [Continuous Mobile Application Security Scanning](https://www.zimperium.com/zscan/).

## Prerequisites

1. PowerShell 7 (PowerShell Core) on the agent or host.
2. Zimperium [MAPS](https://www.zimperium.com/mobile-app-protection/) license that includes zScan functionality.
3. A valid application binary (.ipa, .apk, etc.), either built by the current pipeline or otherwise accessible by the script.
4. API credentials with permissions to upload binaries. In your console, head over to the Authorizations tab in the Account Management section and generate a new API key. At a minimum, the following permissions are required:

- Common Section: Teams - Manage
- zScan Section: zScan Apps - Manage, zScan Assessments - View, zScan Builds - Upload

The script has been verified to run on [Linux/Ubuntu](https://aka.ms/ubuntu-22.04-readme)-, [MacOS](https://aka.ms/macOS-14-readme)-, and [Windows](https://aka.ms/windows-2022-readme)-based Microsoft-hosted agents. Other agents may also work if PowerShell 7 is installed.

## Parameters

Use Azure DevOps [secret variables](https://learn.microsoft.com/en-us/azure/devops/pipelines/process/set-secret-variables) for **client_id** and **secret**. The custom task accepts these as `clientId` and `clientSecret` inputs; when using `PowerShell@2`, bind them to the script environment with the `env:` section as shown below.

### Required

These parameters are required:

- **client_id** and **secret**: API credentials that can be obtained from the console (see the [Prerequisites](#prerequisites) section above).
- **input_file**: the path to the binary or binaries relative to the current workspace. Wildcards are supported, but the script will accept at most 5 files to avoid accidentally uploading too many files. If the pattern matches more than 5 files, you will need to narrow it down. **Note**: Depending on the environment, the script may not be able to access files outside of the current directory or its subdirectories.

### Optional

These parameters are optional, but may be used to supply additional information about the build and/or control the plugin's output.

- **console_url**: zConsole base URL, e.g., `https://ziap.zimperium.com`. The legacy **server_url** parameter is also supported. If neither is supplied, the script uses `https://<client_env>.zimperium.com` when `client_env` is set, otherwise `https://zc202.zimperium.com`. HTTPS is recommended; an explicitly configured HTTP URL sends credentials and bearer tokens without transport encryption.
- **team_name**: team to assign a new application to (default: `Default`). If that team is unavailable, the script falls back to the `Default` team. Existing app team assignments are left unchanged.
- **report_format**: `sarif` (default), `json`, `pdf`, a comma/space-separated list of formats, or `all`. For information on SARIF, see [OASIS Open](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html). When multiple formats are requested, each is downloaded from the same assessment.
- **report_location**: destination folder for the vulnerability report. If not provided, the report is stored in the current workspace. Report location and name are important for [Pipeline Artifact](https://learn.microsoft.com/en-us/azure/devops/pipelines/tasks/reference/publish-pipeline-artifact-v1) collection.
- **report_file_name**: filename of the report. If not provided, the filename will be patterned as follows:
  - For SARIF: `zscan-results-<input>-<AssessmentID>.sarif`
  - For JSON: `zscan-results-<input>-<AssessmentID>.json`
  - For PDF: `zscan-results-<input>-<AssessmentID>.pdf`
  When multiple input files or report formats are selected, the input name and/or format is added to prevent overwrites. For a single input and format, the supplied name is used as-is.
- **wait_for_report**: if `true` (default), wait for analysis and download reports. If `false`, exit after upload. This setting is overridden when `fail_on_scan_findings` is enabled because scan evaluation requires the report.
- **fail_on_scan_findings**: fail the script (nonzero exit code) if findings meet the configured criteria (default: `false`).
- **scan_evaluation_mode**: `any_finding` (default) or `unaccepted_finding_only`.
- **minimum_severity**: `informational`, `low` (default), `medium`, `high`, or `critical`. `Best Practices` findings are excluded from gating.
- **retry_attempts**: number of attempts for transient API/upload failures, 1–10 (default: `3`).
- **retry_delay_seconds**: initial retry delay in seconds, 0–60 (default: `5`).
- **retry_backoff_factor**: exponential retry multiplier, 1–5 (default: `2`).
- **status_timeout_minutes**: maximum assessment wait, 1–360 minutes (default: `45`).
- **status_poll_interval_seconds**: status polling interval, 5–300 seconds (default: `30`).
- **report_timeout_minutes**: maximum wait per report, 1–180 minutes (default: `20`).
- **report_poll_interval_seconds**: report polling interval, 1–120 seconds (default: `6`).
- **network_timeout**: timeout for an individual HTTP request, in seconds (default: `600`).
- **branch_name**: source code branch that the build is based on.
- **build_number**: application build number.
- **environment**: target environment, e.g., uat, dev, prod.
- **client_env**: legacy console environment mnemonic used to build the default console URL when `console_url` and `server_url` are omitted.
- **polling_interval** and **report_timeout**: legacy aliases for status polling interval and assessment timeout, both in seconds. Prefer **status_poll_interval_seconds** and **status_timeout_minutes**.

**Note:**

- Transient upload/API errors are retried with bounded exponential backoff. Assessment status treats transient `404`, `408`, `429`, `500`, `502`, `503`, and `504` responses as pending. Report downloads are polled for transient `404`, `425`, `408`, `429`, `500`, `502`, `503`, `504`, and network errors.
- When `fail_on_scan_findings` is enabled and JSON was not requested, JSON is fetched from the same assessment for evaluation only and then removed; it is not added to `ZSCAN_REPORT_FILE`.
- PDF reports are retrieved by requesting a temporary download URL and downloading the report from that URL.
- The script avoids logging credentials, bearer tokens, or signed report URLs.

## Usage

### Custom Azure Pipelines task

This repository includes a custom Azure DevOps task packaged as an extension. Install the extension in your Azure DevOps organization, then use `ZScan@1` in YAML pipelines:

```yaml
- task: ZScan@1
  displayName: Scan with zScan
  inputs:
    clientId: $(ZSCAN_CLIENT_ID)
    clientSecret: $(ZSCAN_CLIENT_SECRET)
    inputFile: '$(Build.SourcesDirectory)/app/build/outputs/apk/debug/*.apk'
    consoleUrl: https://ziap.zimperium.com
    reportFormat: sarif
    failOnScanFindings: false

- task: PublishPipelineArtifact@1
  displayName: Publish zScan reports
  condition: succeededOrFailed()
  inputs:
    targetPath: $(Build.ArtifactStagingDirectory)
    artifact: zscan-reports
```

Define `ZSCAN_CLIENT_ID` and `ZSCAN_CLIENT_SECRET` as pipeline variables, and mark the secret variable as secret. The task runs with PowerShell 7 (`pwsh`), saves reports under `$(Build.ArtifactStagingDirectory)` by default, and sets `ZSCAN_REPORT_FILE` as a pipeline variable containing the generated report paths.

To test the task before a public release, set `publisher` in [vss-extension.json](./vss-extension.json) to your registered Visual Studio Marketplace publisher ID and package the extension:

```sh
npx --yes tfx-cli extension create --manifest-globs vss-extension.json
```

Upload the resulting `.vsix` from the [Visual Studio Marketplace publisher portal](https://marketplace.visualstudio.com/manage). Share the extension with a test organization and install it there; it isn't publicly visible unless you publish it publicly. For each update, increment both the extension version in `vss-extension.json` and the task version in [task.json](./ZScan/task.json), then package and upload the new version.

### Alternative: use the script with PowerShell@2

If you don't want to install the custom extension, you can invoke `zScan.ps1` using the built-in [PowerShell@2 task](https://learn.microsoft.com/en-us/azure/devops/pipelines/tasks/reference/powershell-v2):

```yaml
- task: PowerShell@2
  displayName: Scan with zScan
  inputs:
    targetType: 'inline'
    pwsh: true
    script: |
      & '$(Build.SourcesDirectory)/zScan.ps1' `
        -console_url 'https://ziap.zimperium.com' `
        -input_file '$(Build.SourcesDirectory)/app/build/outputs/apk/debug/*.apk' `
        -branch_name '$(Build.SourceBranchName)' `
        -build_number '$(Build.BuildNumber)' `
        -report_format 'sarif'
  env:
    ZSCAN_CLIENT_ID: $(ZSCAN_CLIENT_ID)
    ZSCAN_CLIENT_SECRET: $(ZSCAN_CLIENT_SECRET)

- task: PublishPipelineArtifact@1
  displayName: Publish zScan reports
  condition: succeededOrFailed()
  inputs:
    targetPath: $(Build.ArtifactStagingDirectory)
    artifact: zscan-reports
```

Check out this repository in the pipeline or download `zScan.ps1` from a pinned release before invoking it. The script reads credentials from the environment, and `ZSCAN_REPORT_FILE` contains a comma-separated list of generated reports.

### Run zScan.ps1 outside Azure DevOps

Install PowerShell 7, set the API credentials in your environment, and run the script directly. For macOS or Linux:

```sh
export ZSCAN_CLIENT_ID='<client-id>'
export ZSCAN_CLIENT_SECRET='<client-secret>'

pwsh -File ./zScan.ps1 \
  -console_url 'https://ziap.zimperium.com' \
  -input_file './artifacts/app.apk' \
  -report_location './reports' \
  -report_format 'sarif'
```

On Windows, set `$env:ZSCAN_CLIENT_ID` and `$env:ZSCAN_CLIENT_SECRET` in PowerShell, then run `.\zScan.ps1` with the same parameters. Credentials can also be supplied with the `-client_id` and `-secret` parameters. The script prints the generated report paths; `ZSCAN_REPORT_FILE` is set in the script's process and isn't automatically propagated to a parent shell when launched with `pwsh -File`.

## License

This script is licensed under the MIT License. By using this plugin, you agree to the following terms:

```text
MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Enhancements

Submitting improvements to the plugin is welcomed and all pull requests will be approved by Zimperium after review.
