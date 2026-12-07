
# bssh matches hosts by substring itself when BSSH_COMP_SUBSTRING is set, so unlike
# cobra's version of this function, the completions are not filtered by prefix here.
__bssh_handle_standard_completion_case() {
    local tab=$'\t' compline comp longest=0

    for compline in "${completions[@]}"; do
        [[ -z $compline ]] && continue
        COMPREPLY+=("$compline")
        comp=${compline%%$tab*}
        if ((${#comp} > longest)); then
            longest=${#comp}
        fi
    done

    if ((${#COMPREPLY[*]} == 1)); then
        # a single completion gets inserted: strip the description and escape it
        COMPREPLY[0]=$(printf "%q" "${COMPREPLY[0]%%$tab*}")
    else
        __bssh_format_comp_descriptions $longest
    fi
}

__bssh_start_substring() {
    local -x BSSH_COMP_SUBSTRING=1
    __start_bssh "$@"
}

complete -o default -F __bssh_start_substring bssh
