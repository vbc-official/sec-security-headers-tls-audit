<#
.SYNOPSIS
PowerShell runner for standalone skill repository sec-security-headers-tls-audit.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/sec-security-headers-tls-audit'
)

$ErrorActionPreference = 'Stop'
$SkillId = '168'
$SkillSlug = 'sec-security-headers-tls-audit'
$RepoUrl = 'https://github.com/vbc-official/sec-security-headers-tls-audit.git'

$RequiredInputs = @(
    @{ Field = 'Target Domains & Endpoints'; Detail = 'Public web origins, API domains, and CDN/load-balancer termination points.' },
    @{ Field = 'Third-Party Integrations'; Detail = 'Required external script, style, font, image, and iframe origins (e.g., Stripe, analytics).' },
    @{ Field = 'Proxy / Framework Config'; Detail = 'Nginx, Caddy, Cloudflare Transform Rules, or Next.js/Express middleware.' },
    @{ Field = 'Client Compatibility'; Detail = 'Minimum supported browser/OS versions.' }
)
$Checklist = @(
    'Hardened TLS 1.2/1.3 load-balancer/proxy configuration.',
    'Complete HTTP security headers middleware/config (HSTS, nosniff, Referrer-Policy, Permissions-Policy, frame-ancestors).',
    'Strict nonce-based CSP (Report-Only -> Enforced rollout plan).',
    'Verification output from curl/header inspection and `testssl.sh`.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Auditing HTTP Security Headers, HSTS, and TLS Cipher Suites'
            Category = 'Cybersecurity & AppSec'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
