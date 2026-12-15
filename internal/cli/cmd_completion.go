package cli

import "fmt"

// Static candidates and native shell file completion only. Never evaluate
// repository contents or perform command substitution during completion.

func (a *App) cmdCompletion(args []string) error {
	fs := a.newFlagSet("completion")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 1 {
		return usageErr("usage: segel completion <bash|zsh|fish>")
	}
	switch fs.Arg(0) {
	case "bash":
		_, err := fmt.Fprint(a.Stdout, bashCompletionScript)
		return err
	case "zsh":
		_, err := fmt.Fprint(a.Stdout, zshCompletionScript)
		return err
	case "fish":
		_, err := fmt.Fprint(a.Stdout, fishCompletionScript)
		return err
	default:
		return usageErr("unsupported shell %q (expected bash, zsh, or fish)", fs.Arg(0))
	}
}

const bashCompletionScript = `# segel bash completion (static, safe — zero dynamic repo evaluation)
# Only literal candidate lists are passed here. Bash scopes cur to the caller.
_segel_words() {
    local word
    for word in "$@"; do
        if [[ "$word" == "$cur"* ]]; then
            COMPREPLY+=("$word")
        fi
    done
}

_segel_files() {
    local path
    for path in "$cur"*; do
        if [[ -d "$path" || ( -f "$path" && "$path" == *"$1" ) ]]; then
            COMPREPLY+=("$path")
        fi
    done
}

_segel_completions() {
    local cur prev cmd="" sub=""
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    local -a global_flags=(-i --identity --max-size -y --yes --strict-perms -h --help)
    local -a commands=(keygen pubkey key init status doctor hook recipient rekey env seal edit rm mv set unset get run template export decrypt diff merge check completion version help)

    # Find command and optional subcommand skipping global flags.
    local i=1
    while [[ $i -lt $COMP_CWORD ]]; do
        case "${COMP_WORDS[$i]}" in
            -i|--identity|--max-size)
                ((i+=2))
                continue
                ;;
            -*)
                ((i++))
                continue
                ;;
            *)
                if [[ -z "$cmd" ]]; then
                    cmd="${COMP_WORDS[$i]}"
                elif [[ -z "$sub" ]]; then
                    sub="${COMP_WORDS[$i]}"
                fi
                ((i++))
                ;;
        esac
    done

    case "$prev" in
        --format)
            _segel_words dotenv shell json
            return 0
            ;;
        --kind)
            _segel_words env file
            return 0
            ;;
        --role)
            _segel_words human ci recovery
            return 0
            ;;
        -i|--identity|-o|--out|--file|--against|--prod-public-key)
            _segel_files ""
            return 0
            ;;
    esac

    if [[ -z "$cmd" ]]; then
        if [[ "$cur" == -* ]]; then
            _segel_words -v --version "${global_flags[@]}"
        else
            _segel_words "${commands[@]}"
        fi
        return 0
    fi

    case "$cmd" in
        key)
            if [[ -z "$sub" ]]; then
                _segel_words protect unprotect
            fi
            ;;
        hook)
            if [[ -z "$sub" ]]; then
                _segel_words install
            elif [[ "$cur" == -* ]]; then
                _segel_words --force "${global_flags[@]}"
            fi
            ;;
        recipient)
            if [[ -z "$sub" ]]; then
                _segel_words add remove rotate list
            elif [[ "$cur" == -* ]]; then
                case "$sub" in
                    add)    _segel_words --role -e --env --all --allow-dirty "${global_flags[@]}" ;;
                    remove) _segel_words -e --env --all --confirm-self-removal --allow-dirty "${global_flags[@]}" ;;
                    rotate) _segel_words --allow-dirty "${global_flags[@]}" ;;
                    list)   _segel_words "${global_flags[@]}" ;;
                esac
            fi
            ;;
        env)
            if [[ -z "$sub" ]]; then
                _segel_words rename check-keys sync-example
            elif [[ "$cur" == -* ]]; then
                case "$sub" in
                    rename)       _segel_words --allow-dirty "${global_flags[@]}" ;;
                    check-keys)   _segel_words -e --env --all --against --strict "${global_flags[@]}" ;;
                    sync-example) _segel_words -e --env -o --out "${global_flags[@]}" ;;
                esac
            fi
            ;;
        completion)
            if [[ -z "$sub" ]]; then
                _segel_words bash zsh fish
            fi
            ;;
        keygen)
            [[ "$cur" == -* ]] && _segel_words --passphrase --ci --stdout -o --out --force "${global_flags[@]}"
            ;;
        init)
            [[ "$cur" == -* ]] && _segel_words --single --envs --name --prod-public-key --no-hook "${global_flags[@]}"
            ;;
        doctor)
            [[ "$cur" == -* ]] && _segel_words --strict "${global_flags[@]}"
            ;;
        rekey)
            [[ "$cur" == -* ]] && _segel_words -e --env --all --force --rotate-token --recover-token-mismatch --confirm-token-recovery --allow-dirty "${global_flags[@]}"
            ;;
        seal)
            if [[ "$cur" == -* ]]; then
                _segel_words -e --env --kind -o --out --rm "${global_flags[@]}"
            else
                _segel_files ""
            fi
            ;;
        edit|rm|mv|decrypt|diff|merge)
            if [[ "$cur" == -* ]]; then
                case "$cmd" in
                    decrypt) _segel_words -o --out --mode --force "${global_flags[@]}" ;;
                    diff)    _segel_words --values --text "${global_flags[@]}" ;;
                    merge)   _segel_words --ours --theirs "${global_flags[@]}" ;;
                    rm|mv)   _segel_words --allow-dirty "${global_flags[@]}" ;;
                    edit)    _segel_words "${global_flags[@]}" ;;
                esac
            else
                _segel_files .segel
            fi
            ;;
        set)
            if [[ "$prev" == --generate ]]; then
                _segel_words default hex:32 base64url:32 base64:32 alnum:32 uuid
            elif [[ "$cur" == -* ]]; then
                _segel_words -e --env --file --stdin --raw --generate --overwrite "${global_flags[@]}"
            fi
            ;;
        unset)
            [[ "$cur" == -* ]] && _segel_words -e --env --file "${global_flags[@]}"
            ;;
        get)
            [[ "$cur" == -* ]] && _segel_words -e --env --file --raw "${global_flags[@]}"
            ;;
        template)
            if [[ "$cur" == -* ]]; then
                _segel_words -e --env --file --inject -o --out --mode --force --stdout "${global_flags[@]}"
            else
                _segel_files ""
            fi
            ;;
        run)
            [[ "$cur" == -* ]] && _segel_words -e --env --file --inject --file-env --no-env --allow-disk-temp --override --strict --consume-identity "${global_flags[@]}"
            ;;
        export)
            [[ "$cur" == -* ]] && _segel_words -e --env --file --format -o --out --force "${global_flags[@]}"
            ;;
        check)
            [[ "$cur" == -* ]] && _segel_words --staged --all --range --base --decrypt --recovery -e --env "${global_flags[@]}"
            ;;
    esac
}
complete -o filenames -F _segel_completions segel
`

const zshCompletionScript = `#compdef segel
# segel zsh completion (static, safe — zero dynamic repo evaluation)

_segel() {
    local -a commands
    commands=(
        'keygen:Generate a hybrid PQ identity (local or --ci)'
        'pubkey:Print the active identity public key (age1pq1...)'
        'key:Protect or unprotect an identity file with a passphrase'
        'init:Initialize .segel.toml, .gitattributes, and .gitignore'
        'doctor:Check local permissions, hook and recovery setup'
        'status:Show active identity, decryptable envs, hooks, and warnings'
        'hook:Install fail-closed Git pre-commit hook'
        'recipient:Manage recipients (add, remove, rotate, list)'
        'rekey:Re-seal environments (auto-rotates env_token on removals)'
        'env:Manage environments (rename, check-keys, sync-example)'
        'seal:Encrypt a secret file into a tracked .segel file'
        'edit:Decrypt to tmpfs, edit with hardened editor, and re-seal'
        'rm:Remove a managed .segel file from .segel.toml and disk'
        'mv:Move a managed .segel file and re-bind its header path'
        'set:Set a single key in a sealed kind=env file'
        'unset:Remove a single key from a sealed kind=env file'
        'get:Print a single key value from a sealed kind=env file'
        'run:Run a command with sealed variables or temporary files'
        'template:Render a configuration from sealed variables'
        'export:Export decrypted env secrets (dotenv, shell, or json)'
        'decrypt:Decrypt a .segel file to stdout or a gitignored file'
        'diff:Diff a .segel file across Git revisions (keys-only by default)'
        'merge:Resolve a Git conflict on a .segel file'
        'check:Run fail-closed Git/CI secret and PQC integrity checks'
        'completion:Output static shell completion script (bash, zsh, fish)'
        'version:Print segel version'
        'help:Show help'
    )

    local -a global_flags=(
        '(-i --identity)'{-i,--identity}'[Path to hybrid PQ identity file]:file:_files'
        '--max-size[Maximum plaintext payload size]:size:'
        '(-y --yes)'{-y,--yes}'[Skip ordinary confirmations]'
        '--strict-perms[Refuse group/world-readable identity files even in CI]'
        '(-h --help)'{-h,--help}'[Show help]'
    )
    _arguments -C "${global_flags[@]}" \
        '(-v --version)'{-v,--version}'[Show version]' \
        '1:command:->cmd' \
        '*::args:->args'

    case "$state" in
        cmd)
            _describe -t commands 'segel commands' commands
            ;;
        args)
            case "$words[1]" in
                key)
                    local -a subcmds=('protect:Wrap identity key with scrypt passphrase' 'unprotect:Remove scrypt passphrase wrapper')
                    _describe 'key subcommands' subcmds
                    ;;
                hook)
                    local -a subcmds=('install:Install pre-commit hook')
                    _describe 'hook subcommands' subcmds
                    ;;
                recipient)
                    local -a subcmds=('add:Add a PQ recipient' 'remove:Remove a recipient and rotate env_token' 'rotate:Rotate recipient key repo-wide' 'list:List recipients and environments')
                    _describe 'recipient subcommands' subcmds
                    ;;
                env)
                    local -a subcmds=('rename:Rename an environment' 'check-keys:Check env key parity against .env.example' 'sync-example:Sync plaintext .env.example keys from an env')
                    _describe 'env subcommands' subcmds
                    ;;
                completion)
                    local -a shells=('bash' 'zsh' 'fish')
                    _describe 'shell' shells
                    ;;
                edit|rm|mv|decrypt|diff|merge)
                    _files -g '*.segel'
                    ;;
                seal)
                    _arguments \
                        '(-e --env)'{-e,--env}'[Target environment]:env:' \
                        '--kind[File kind]:kind:(env file)' \
                        '(-o --out)'{-o,--out}'[Output .segel path]:file:_files' \
                        '--rm[Delete plaintext source after verify]' \
                        '*:file:_files'
                    ;;
                set)
                    _arguments "${global_flags[@]}" \
                        '(-e --env)'{-e,--env}'[Target environment]:env:' \
                        '--file[Target sealed .env file]:file:_files -g "*.segel"' \
                        '--stdin[Read secret value from stdin]' \
                        '--raw[Preserve trailing newline with --stdin]' \
                        '1:key:' \
                        '--generate[Generate a secret]:spec:(default hex\:32 base64url\:32 base64\:32 alnum\:32 uuid)' \
                        '--overwrite[Allow generation over an existing key]'
                    ;;
                unset)
                    _arguments \
                        '(-e --env)'{-e,--env}'[Target environment]:env:' \
                        '--file[Target sealed .env file]:file:_files -g "*.segel"'
                    ;;
                get)
                    _arguments \
                        '(-e --env)'{-e,--env}'[Target environment]:env:' \
                        '--file[Target sealed .env file]:file:_files -g "*.segel"' \
                        '--raw[Print raw value without trailing newline]'
                    ;;
                export)
                    _arguments \
                        '(-e --env)'{-e,--env}'[Target environment]:env:' \
                        '*--file[Explicit sealed file]:file:_files -g "*.segel"' \
                        '--format[Output format]:format:(dotenv shell json)' \
                        '(-o --out)'{-o,--out}'[Output file path]:file:_files' \
                        '--force[Allow unignored repo output]'
                    ;;
                template)
                    _arguments "${global_flags[@]}" \
                        '(-e --env)'{-e,--env}'[Target environment]:env:' \
                        '*--file[Explicit sealed file]:file:_files -g "*.segel"' \
                        '*--inject[Allow this sealed key]:key:' \
                        '(-o --out)'{-o,--out}'[Write rendered output]:file:_files' \
                        '--mode[Octal output permissions]:mode:' \
                        '--force[Allow tracked or unignored output]' \
                        '--stdout[Write plaintext to stdout]' \
                        '1:template file:_files'
                    ;;
                run)
                    _arguments "${global_flags[@]}" \
                        '(-e --env)'{-e,--env}'[Target environment]:env:' \
                        '*--file[Explicit sealed file]:file:_files -g "*.segel"' \
                        '*--inject[Add only this sealed key]:key:' \
                        '*--file-env[Expose a temporary file path]:VAR=path.segel:' \
                        '--no-env[Skip sealed env files]' \
                        '--allow-disk-temp[Permit disk-backed files in CI]' \
                        '--override[Override existing process env vars]' \
                        '--strict[Fail on shadowed env vars]' \
                        '--consume-identity[Wipe and unlink SEGEL_IDENTITY_FILE before exec]'
                    ;;
                init)
                    _arguments \
                        '--single[Create a single environment]' \
                        '--envs[Comma-separated environments]:envs:' \
                        '--name[Local recipient name]:name:' \
                        '--prod-public-key[Separate production public key]:file:_files' \
                        '--no-hook[Skip hook installation]'
                    ;;
                doctor)
                    _arguments '--strict[Fail on warnings]'
                    ;;
                check)
                    _arguments \
                        '--staged[Check staged Git index]' \
                        '--all[Check full HEAD tree]' \
                        '--range[Check commit range <base>..HEAD]:range:' \
                        '--base[Base ref for security diff]:rev:' \
                        '--recovery[Verify a recovery identity against HEAD]' \
                        '--decrypt[Key-bearing AEAD + rcpt check]' \
                        '(-e --env)'{-e,--env}'[Environment for --decrypt or --recovery]:env:'
                    ;;
            esac
            ;;
    esac
}

compdef _segel segel
`

const fishCompletionScript = `# segel fish completion (static, safe — zero dynamic repo evaluation)
set -l segel_cmds keygen pubkey key init status doctor hook recipient rekey env seal edit rm mv set unset get run template export decrypt diff merge check completion version help

complete -c segel -f
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "keygen" -d "Generate a hybrid PQ identity"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "pubkey" -d "Print active public key"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "key" -d "Protect or unprotect identity key"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "init" -d "Initialize .segel.toml, .gitattributes, .gitignore"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "doctor" -d "Check local permissions, hook and recovery setup"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "status" -d "Show identity, envs, hooks, warnings"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "hook" -d "Install Git pre-commit hook"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "recipient" -d "Manage recipients"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "rekey" -d "Re-seal environments"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "env" -d "Manage environments (rename, check-keys, sync-example)"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "seal" -d "Encrypt a secret file"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "edit" -d "Edit a sealed file on tmpfs"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "rm" -d "Remove a sealed file"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "mv" -d "Move a sealed file"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "set" -d "Set a single .env key"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "unset" -d "Remove a single .env key"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "get" -d "Print a single .env key"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "run" -d "Run with sealed variables or temporary files"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "template" -d "Render a configuration from sealed variables"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "export" -d "Export decrypted env secrets"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "decrypt" -d "Decrypt a sealed file"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "diff" -d "Diff a sealed file across revisions"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "merge" -d "Resolve Git conflict on a sealed file"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "check" -d "Run fail-closed Git/CI checks"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "completion" -d "Output shell completion script"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "version" -d "Print segel version"
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -a "help" -d "Show help"

# Subcommands
complete -c segel -n "__fish_seen_subcommand_from key" -a "protect unprotect"
complete -c segel -n "__fish_seen_subcommand_from hook" -a "install"
complete -c segel -n "__fish_seen_subcommand_from recipient" -a "add remove rotate list"
complete -c segel -n "__fish_seen_subcommand_from env" -a "rename check-keys sync-example"
complete -c segel -n "__fish_seen_subcommand_from completion" -a "bash zsh fish"

# Native file completion
complete -c segel -n "__fish_seen_subcommand_from edit rm mv decrypt diff merge" -a "*.segel .*.segel */"
complete -c segel -n "__fish_seen_subcommand_from seal" -F

# Global flags
complete -c segel -s i -l identity -r -F
complete -c segel -l max-size -x
complete -c segel -s y -l yes
complete -c segel -l strict-perms
complete -c segel -s h -l help
complete -c segel -n "not __fish_seen_subcommand_from $segel_cmds" -s v -l version

# Command flags
complete -c segel -n "__fish_seen_subcommand_from template" -F
complete -c segel -n "__fish_seen_subcommand_from template" -s e -l env -x
complete -c segel -n "__fish_seen_subcommand_from template" -l file -r -F
complete -c segel -n "__fish_seen_subcommand_from template" -l inject -x -d "Allow this sealed key (repeatable)"
complete -c segel -n "__fish_seen_subcommand_from template" -s o -l out -r -F
complete -c segel -n "__fish_seen_subcommand_from template" -l mode -x
complete -c segel -n "__fish_seen_subcommand_from template" -l force
complete -c segel -n "__fish_seen_subcommand_from template" -l stdout
complete -c segel -n "__fish_seen_subcommand_from run" -s e -l env -x
complete -c segel -n "__fish_seen_subcommand_from run" -l file -r -F
complete -c segel -n "__fish_seen_subcommand_from run" -l file-env -x -d "VAR=path.segel (repeatable)"
complete -c segel -n "__fish_seen_subcommand_from run" -l no-env
complete -c segel -n "__fish_seen_subcommand_from run" -l allow-disk-temp
complete -c segel -n "__fish_seen_subcommand_from set" -l generate -xa "default hex:32 base64url:32 base64:32 alnum:32 uuid"
complete -c segel -n "__fish_seen_subcommand_from set" -l overwrite
complete -c segel -n "__fish_seen_subcommand_from init" -l prod-public-key -r -F -d "Separate production public key"
complete -c segel -n "__fish_seen_subcommand_from doctor" -l strict -d "Fail on warnings"
complete -c segel -n "__fish_seen_subcommand_from check" -l recovery -d "Verify a recovery identity against HEAD"
complete -c segel -n "__fish_seen_subcommand_from run" -l inject -x -d "Add only this sealed key (repeatable)"
complete -c segel -n "__fish_seen_subcommand_from export" -l format -xa "dotenv shell json"
complete -c segel -n "__fish_seen_subcommand_from seal" -l kind -xa "env file"
complete -c segel -n "__fish_seen_subcommand_from recipient" -l role -xa "human ci recovery"
complete -c segel -n "__fish_seen_subcommand_from set" -l stdin -d "Read value from stdin"
complete -c segel -n "__fish_seen_subcommand_from set get" -l raw -d "Preserve/emit exact raw bytes"
complete -c segel -n "__fish_seen_subcommand_from env" -l strict -d "Fail on extra keys"
`
