# PSScriptAnalyzer settings for install/windows.ps1. CI runs the analyzer on
# Windows PowerShell 5.1 (.github/workflows/windows.yml).
@{
    Severity     = @('Error', 'Warning')

    ExcludeRules = @(
        # The script is a console program: it shows colored steps to a person.
        'PSAvoidUsingWriteHost'
        # The functions read the parameters of the script. The rule does not see that.
        'PSReviewUnusedParameter'
        # The script asks with Confirm-Action before it changes the PC, not with -WhatIf.
        'PSUseShouldProcessForStateChangingFunctions'
        # Get-OllamaModels, Get-LmStudioModels, and Get-ContainerLabels return lists.
        'PSUseSingularNouns'
        # The empty catch blocks skip optional steps: an OS architecture that .NET
        # cannot read, and a console encoding that cannot change.
        'PSAvoidUsingEmptyCatchBlock'
    )

    Rules        = @{
        # The script supports Windows PowerShell 5.1.
        PSUseCompatibleSyntax = @{
            Enable         = $true
            TargetVersions = @('5.1')
        }
    }
}
