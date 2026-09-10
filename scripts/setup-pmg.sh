#!/usr/bin/env bash
set -euo pipefail

umask 027

PROJECT_NAME="pmg-ai-filter"
OPT_DIR="/opt/${PROJECT_NAME}"
CONFIG_DIR="/etc/${PROJECT_NAME}"
CONFIG_FILE="${CONFIG_DIR}/config.json"
VERSION_FILE="${CONFIG_DIR}/version"
BACKUP_ROOT="${CONFIG_DIR}/backups"
SA_DIR="/etc/mail/spamassassin"
PLUGIN_DEST="${SA_DIR}/PMGAIFilter.pm"
SA_CONFIG_DEST="${SA_DIR}/pmg-ai-filter.cf"
CUSTOM_CF="${SA_DIR}/custom.cf"
MANAGER_LINK="/usr/local/sbin/pmg-ai-filter"
OPENROUTER_MODELS_URL="https://openrouter.ai/api/v1/models"
OPENROUTER_CHAT_URL="https://openrouter.ai/api/v1/chat/completions"
# Suggested default for new installs / manual entry when no model is configured yet.
DEFAULT_MODEL="nvidia/nemotron-3-super-120b-a12b:free"

resolve_script_dir() {
  local source dir
  source="${BASH_SOURCE[0]}"
  while [ -h "$source" ]; do
    dir="$(cd -P "$(dirname "$source")" >/dev/null 2>&1 && pwd)"
    source="$(readlink "$source")"
    [[ "$source" != /* ]] && source="${dir}/${source}"
  done
  cd -P "$(dirname "$source")" >/dev/null 2>&1 && pwd
}

SCRIPT_DIR="$(resolve_script_dir)"
APP_DIR="$(cd "${SCRIPT_DIR}/.." >/dev/null 2>&1 && pwd)"
PLUGIN_SRC="${APP_DIR}/packaging/spamassassin/PMGAIFilter.pm"
SA_CONFIG_SRC="${APP_DIR}/packaging/spamassassin/pmg-ai-filter.cf"
INCOMING_VERSION="$(tr -d '\r\n' < "${APP_DIR}/VERSION" 2>/dev/null || printf 'unknown')"
TRACE_FILE=""
TRACE_STARTED=0

log() {
  printf '%s\n' "$*"
}

warn_msg() {
  printf 'WARNING: %s\n' "$*" >&2
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

init_trace() {
  local action timestamp trace_dir
  action="${1:-unknown}"
  timestamp="$(date +%Y%m%d-%H%M%S)"
  trace_dir="${APP_DIR}/logs"

  if ! mkdir -p "$trace_dir" 2>/dev/null; then
    trace_dir="/tmp/pmg-ai-filter-logs"
    mkdir -p "$trace_dir"
  fi

  TRACE_FILE="${PMG_AI_FILTER_TRACE_FILE:-${trace_dir}/setup-${action}-${timestamp}-$$.log}"
  touch "$TRACE_FILE" 2>/dev/null || die "cannot write trace file: ${TRACE_FILE}"
  chmod 0640 "$TRACE_FILE" 2>/dev/null || true

  exec > >(tee -a "$TRACE_FILE") 2>&1
  TRACE_STARTED=1
  trap 'finish_trace $?' EXIT

  log "=== PMG AI Filter setup trace started $(date -Is) ==="
  log "Trace file: ${TRACE_FILE}"
  log "Action: ${action}"
  log "App dir: ${APP_DIR}"
  log "Script dir: ${SCRIPT_DIR}"
  log "Incoming version: ${INCOMING_VERSION}"
  log "Effective user: $(id 2>/dev/null || printf 'unknown')"
  log "Working directory: $(pwd)"
  log "Kernel: $(uname -a 2>/dev/null || printf 'unknown')"
  if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    log "OS: ${PRETTY_NAME:-unknown}"
  fi
  log "Bash: ${BASH_VERSION:-unknown}"
  if command -v perl >/dev/null 2>&1; then
    log "Perl: $(perl -e 'printf "%vd", $^V' 2>/dev/null || printf 'unknown')"
  else
    log "Perl: not found yet"
  fi
  if command -v spamassassin >/dev/null 2>&1; then
    log "SpamAssassin: $(spamassassin -V 2>/dev/null | head -n 1 || printf 'found')"
  else
    log "SpamAssassin: not found"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    log "pmg-smtp-filter active: $(systemctl is-active pmg-smtp-filter 2>/dev/null || printf 'unknown')"
  fi
  log "Note: API keys and raw email content are intentionally not printed."
  log "=========================================================="
}

finish_trace() {
  local status
  status="$1"
  if [ "$TRACE_STARTED" = "1" ]; then
    log "=========================================================="
    log "Setup action finished with exit status ${status} at $(date -Is)"
    log "Trace file: ${TRACE_FILE}"
    log "Share this trace file for debugging if installation fails."
  fi
  return "$status"
}

usage() {
  cat <<'EOF'
PMG AI Filter installer and manager

Usage:
  ./scripts/setup-pmg.sh install
  ./scripts/setup-pmg.sh reconfigure
  ./scripts/setup-pmg.sh list-models
  ./scripts/setup-pmg.sh test-openrouter
  ./scripts/setup-pmg.sh show-config
  ./scripts/setup-pmg.sh validate
  ./scripts/setup-pmg.sh uninstall

Install/update flow:
  unzip release as /opt/pmg-ai-filter
  cd /opt/pmg-ai-filter
  sudo bash ./scripts/setup-pmg.sh install
EOF
}

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    die "run this command as root"
  fi
}

require_file() {
  [ -f "$1" ] || die "missing required file: $1"
}

require_release_files() {
  require_file "$PLUGIN_SRC"
  require_file "$SA_CONFIG_SRC"
}

confirm() {
  local prompt default answer
  prompt="$1"
  default="${2:-n}"

  if [ ! -t 0 ]; then
    [ "$default" = "y" ]
    return
  fi

  if [ "$default" = "y" ]; then
    read -r -p "${prompt} [Y/n]: " answer
    answer="${answer:-y}"
  else
    read -r -p "${prompt} [y/N]: " answer
    answer="${answer:-n}"
  fi

  [[ "$answer" =~ ^[Yy]$ ]]
}

prompt_value() {
  local prompt default value
  prompt="$1"
  default="${2:-}"

  if [ -n "$default" ]; then
    read -r -p "${prompt} [${default}]: " value
    printf '%s' "${value:-$default}"
  else
    read -r -p "${prompt}: " value
    printf '%s' "$value"
  fi
}

prompt_secret() {
  local prompt default value
  prompt="$1"
  default="${2:-}"

  if [ -n "$default" ]; then
    read -r -s -p "${prompt} [keep existing if blank]: " value
    printf '\n' >&2
    printf '%s' "${value:-$default}"
  else
    read -r -s -p "${prompt}: " value
    printf '\n' >&2
    printf '%s' "$value"
  fi
}

install_dependencies() {
  command -v apt-get >/dev/null 2>&1 || die "apt-get not found; this installer is intended for PMG/Debian"

  log "Installing required Debian packages..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y \
    ca-certificates \
    curl \
    libio-socket-ssl-perl \
    libjson-xs-perl \
    libwww-perl \
    perl
}

json_get() {
  local key default
  key="$1"
  default="${2:-}"

  if [ ! -r "$CONFIG_FILE" ]; then
    printf '%s' "$default"
    return
  fi

  perl -MJSON::XS -e '
    my ($file, $key, $default) = @ARGV;
    open my $fh, "<", $file or do { print $default; exit 0 };
    local $/;
    my $raw = <$fh>;
    my $json = eval { decode_json($raw) } || {};
    my $value = exists $json->{$key} ? $json->{$key} : $default;
    print defined($value) ? $value : "";
  ' "$CONFIG_FILE" "$key" "$default"
}

ensure_directories() {
  log "Ensuring config, backup, log, and stats directories exist..."
  mkdir -p "$CONFIG_DIR" "$BACKUP_ROOT" "${APP_DIR}/logs" "${APP_DIR}/stats"
  chmod 0755 "$CONFIG_DIR"
  chmod 0700 "$BACKUP_ROOT"
}

detect_runtime_identity() {
  local user group process_identity
  user="$(systemctl show -p User --value pmg-smtp-filter 2>/dev/null || true)"
  group="$(systemctl show -p Group --value pmg-smtp-filter 2>/dev/null || true)"

  if [ -z "$user" ] && command -v pgrep >/dev/null 2>&1 && command -v ps >/dev/null 2>&1; then
    process_identity="$(pgrep -f 'pmg-smtp-filter' 2>/dev/null | while read -r pid; do ps -o user= -o group= -p "$pid" 2>/dev/null; done | awk 'NF >= 2 { print $1 ":" $2; exit }')"
    if [ -n "$process_identity" ]; then
      user="${process_identity%%:*}"
      group="${process_identity##*:}"
    fi
  fi

  [ -n "$user" ] || user="root"
  if [ -z "$group" ]; then
    group="$(id -gn "$user" 2>/dev/null || true)"
  fi
  [ -n "$group" ] || group="root"

  printf '%s:%s' "$user" "$group"
}

apply_permissions() {
  local runtime_user runtime_group
  runtime_user="$(json_get runtime_user root)"
  runtime_group="$(json_get runtime_group root)"

  log "Applying permissions for runtime identity ${runtime_user}:${runtime_group}..."

  if ! getent group "$runtime_group" >/dev/null 2>&1; then
    warn_msg "runtime group '$runtime_group' does not exist; falling back to root"
    runtime_group="root"
  fi

  chown root:root "$APP_DIR" 2>/dev/null || true
  chmod 0755 "$APP_DIR" 2>/dev/null || true

  mkdir -p "${APP_DIR}/logs" "${APP_DIR}/stats"
  chown root:"$runtime_group" "${APP_DIR}/logs" "${APP_DIR}/stats"
  chmod 0770 "${APP_DIR}/logs" "${APP_DIR}/stats"

  if [ -f "${APP_DIR}/logs/filter.log" ]; then
    chown root:"$runtime_group" "${APP_DIR}/logs/filter.log"
    chmod 0660 "${APP_DIR}/logs/filter.log"
  fi
  if [ -f "${APP_DIR}/stats/stats.jsonl" ]; then
    chown root:"$runtime_group" "${APP_DIR}/stats/stats.jsonl"
    chmod 0660 "${APP_DIR}/stats/stats.jsonl"
  fi

  if [ -f "$CONFIG_FILE" ]; then
    chown root:"$runtime_group" "$CONFIG_FILE"
    chmod 0640 "$CONFIG_FILE"
  fi
}

fetch_models_json() {
  local api_key out_file
  api_key="$1"
  out_file="$2"

  curl -fsS --connect-timeout 10 --max-time 30 \
    -H "Authorization: Bearer ${api_key}" \
    "$OPENROUTER_MODELS_URL" \
    -o "$out_file"
}

provider_from_model() {
  local model
  model="$1"
  if [[ "$model" == */* ]]; then
    printf '%s' "${model%%/*}"
  else
    printf 'unknown'
  fi
}

is_valid_model_id() {
  local model
  model="$1"
  [[ "$model" == */* ]] && [[ ! "$model" =~ [[:space:]] ]]
}

SELECTED_VALUE=""
SELECTED_MODEL=""

choose_from_array() {
  local prompt count choice
  prompt="$1"
  shift
  local items=("$@")
  count="${#items[@]}"

  [ "$count" -gt 0 ] || return 1

  local i=1
  for item in "${items[@]}"; do
    printf '  %d) %s\n' "$i" "$item" >&2
    i=$((i + 1))
  done

  while true; do
    read -r -p "${prompt} [1-${count}]: " choice
    if [[ "$choice" =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && [ "$choice" -le "$count" ]; then
      SELECTED_VALUE="${items[$((choice - 1))]}"
      return 0
    fi
    warn_msg "choose a number between 1 and ${count}"
  done
}

choose_model() {
  local api_key current_model tmp provider model
  api_key="$1"
  current_model="${2:-}"
  tmp="$(mktemp)"

  SELECTED_MODEL=""

  if is_valid_model_id "$current_model" && confirm "Keep current model '${current_model}'?" y; then
    rm -f "$tmp"
    SELECTED_MODEL="$current_model"
    return
  fi

  if [ -n "$current_model" ]; then
    warn_msg "existing model value is invalid or polluted; selecting a new model"
  fi

  log "Fetching available OpenRouter models..." >&2
  if ! fetch_models_json "$api_key" "$tmp"; then
    warn_msg "could not fetch OpenRouter models"
    rm -f "$tmp"
    model="$(prompt_value "Enter OpenRouter model id manually" "${current_model:-$DEFAULT_MODEL}")"
    [ -n "$model" ] || die "model id is required"
    SELECTED_MODEL="$model"
    return
  fi

  mapfile -t providers < <(perl -MJSON::XS -e '
    local $/;
    my $raw = <STDIN>;
    my $json = eval { decode_json($raw) } || {};
    my %providers;
    for my $item (@{$json->{data} || []}) {
      my $id = $item->{id} || next;
      my ($provider) = split m{/}, $id, 2;
      $providers{$provider || "unknown"} = 1;
    }
    print join("\n", sort keys %providers);
  ' < "$tmp")

  if [ "${#providers[@]}" -eq 0 ]; then
    warn_msg "OpenRouter returned no models"
    rm -f "$tmp"
    model="$(prompt_value "Enter OpenRouter model id manually" "${current_model:-$DEFAULT_MODEL}")"
    [ -n "$model" ] || die "model id is required"
    SELECTED_MODEL="$model"
    return
  fi

  log "Choose an OpenRouter provider:" >&2
  choose_from_array "Provider" "${providers[@]}"
  provider="$SELECTED_VALUE"

  mapfile -t models < <(perl -MJSON::XS -e '
    my ($provider) = @ARGV;
    local $/;
    my $raw = <STDIN>;
    my $json = eval { decode_json($raw) } || {};
    my @models;
    for my $item (@{$json->{data} || []}) {
      my $id = $item->{id} || next;
      next unless index($id, "$provider/") == 0;
      my $name = $item->{name} || "";
      push @models, $name ? "$id - $name" : $id;
    }
    print join("\n", sort @models);
  ' "$provider" < "$tmp")

  rm -f "$tmp"

  [ "${#models[@]}" -gt 0 ] || die "no models found for provider ${provider}"

  log "Choose a model:" >&2
  choose_from_array "Model" "${models[@]}"
  model="$SELECTED_VALUE"
  model="${model%% - *}"
  SELECTED_MODEL="$model"
}

write_config() {
  local api_key model timeout high_threshold medium_threshold low_threshold ham_threshold max_body max_header runtime_user runtime_group logs_enabled stats_enabled

  api_key="$1"
  model="$2"
  timeout="$3"
  high_threshold="$4"
  medium_threshold="$5"
  low_threshold="$6"
  ham_threshold="$7"
  max_body="$8"
  max_header="$9"
  runtime_user="${10}"
  runtime_group="${11}"
  logs_enabled="${12}"
  stats_enabled="${13}"

  mkdir -p "$CONFIG_DIR"
  log "Writing sanitized runtime config to ${CONFIG_FILE}..."

  local tmp
  tmp="$(mktemp)"
  PMG_OPENROUTER_API_KEY="$api_key" \
  PMG_MODEL="$model" \
  PMG_TIMEOUT="$timeout" \
  PMG_HIGH_THRESHOLD="$high_threshold" \
  PMG_MEDIUM_THRESHOLD="$medium_threshold" \
  PMG_LOW_THRESHOLD="$low_threshold" \
  PMG_HAM_THRESHOLD="$ham_threshold" \
  PMG_MAX_BODY="$max_body" \
  PMG_MAX_HEADER="$max_header" \
  PMG_RUNTIME_USER="$runtime_user" \
  PMG_RUNTIME_GROUP="$runtime_group" \
  PMG_LOGS_ENABLED="$logs_enabled" \
  PMG_STATS_ENABLED="$stats_enabled" \
  PMG_LOG_FILE="${APP_DIR}/logs/filter.log" \
  PMG_STATS_FILE="${APP_DIR}/stats/stats.jsonl" \
  PMG_LOG_MAX_BYTES="10485760" \
  PMG_STATS_MAX_BYTES="10485760" \
  PMG_OPENROUTER_URL="$OPENROUTER_CHAT_URL" \
  perl -MJSON::XS -e '
    my %config = (
      openrouter_api_key       => $ENV{PMG_OPENROUTER_API_KEY},
      openrouter_url           => $ENV{PMG_OPENROUTER_URL},
      model                    => $ENV{PMG_MODEL},
      timeout_seconds          => 0 + $ENV{PMG_TIMEOUT},
      max_body_chars           => 0 + $ENV{PMG_MAX_BODY},
      max_header_chars         => 0 + $ENV{PMG_MAX_HEADER},
      high_threshold           => 0 + $ENV{PMG_HIGH_THRESHOLD},
      medium_threshold         => 0 + $ENV{PMG_MEDIUM_THRESHOLD},
      low_threshold            => 0 + $ENV{PMG_LOW_THRESHOLD},
      ham_threshold            => 0 + $ENV{PMG_HAM_THRESHOLD},
      reputation_boost_min     => 0.10,
      circuit_breaker_failures => 5,
      circuit_breaker_cooldown => 300,
      logs_enabled             => $ENV{PMG_LOGS_ENABLED} eq "1" ? JSON::XS::true : JSON::XS::false,
      stats_enabled            => $ENV{PMG_STATS_ENABLED} eq "1" ? JSON::XS::true : JSON::XS::false,
      log_file                 => $ENV{PMG_LOG_FILE},
      stats_file               => $ENV{PMG_STATS_FILE},
      log_max_bytes            => 0 + $ENV{PMG_LOG_MAX_BYTES},
      stats_max_bytes          => 0 + $ENV{PMG_STATS_MAX_BYTES},
      runtime_user             => $ENV{PMG_RUNTIME_USER},
      runtime_group            => $ENV{PMG_RUNTIME_GROUP},
      site_url                 => "https://proxmox.local/pmg-ai-filter",
      app_title                => "PMG AI Filter",
    );
    print JSON::XS->new->canonical->pretty->encode(\%config);
  ' > "$tmp"

  install -m 0640 "$tmp" "$CONFIG_FILE"
  rm -f "$tmp"

  if getent group "$runtime_group" >/dev/null 2>&1; then
    chown root:"$runtime_group" "$CONFIG_FILE"
  else
    chown root:root "$CONFIG_FILE"
  fi
  log "Config written for model '${model}', timeout ${timeout}s, thresholds high=${high_threshold} medium=${medium_threshold} low=${low_threshold} ham=${ham_threshold}."
}

configure_interactive() {
  local existing_key existing_model existing_timeout existing_high existing_medium existing_low existing_ham existing_body existing_header detected runtime_user runtime_group logs_enabled stats_enabled api_key model

  existing_key="$(json_get openrouter_api_key '')"
  existing_model="$(json_get model '')"
  existing_timeout="$(json_get timeout_seconds 3)"
  existing_high="$(json_get high_threshold 0.90)"
  existing_medium="$(json_get medium_threshold 0.70)"
  existing_low="$(json_get low_threshold 0.50)"
  existing_ham="$(json_get ham_threshold 0.10)"
  existing_body="$(json_get max_body_chars 6000)"
  existing_header="$(json_get max_header_chars 1200)"
  logs_enabled="$(json_get logs_enabled 1)"
  stats_enabled="$(json_get stats_enabled 1)"

  # Always re-detect from the live system; never trust a cached value in config.
  # A stale root:root from the first install (run before the service started)
  # would otherwise be silently preserved through every subsequent update.
  detected="$(detect_runtime_identity)"
  runtime_user="${detected%%:*}"
  runtime_group="${detected##*:}"
  if [ "$runtime_user" = "root" ]; then
    # Detection fell back to root — try to read directly from the unit file which
    # is always present regardless of whether the service is currently running.
    local unit_user unit_group
    unit_user="$(systemctl show -p User --value pmg-smtp-filter 2>/dev/null || true)"
    unit_group="$(systemctl show -p Group --value pmg-smtp-filter 2>/dev/null || true)"
    if [ -n "$unit_user" ] && [ "$unit_user" != "root" ]; then
      runtime_user="$unit_user"
      runtime_group="${unit_group:-$unit_user}"
      log "Runtime identity corrected from systemd unit: ${runtime_user}:${runtime_group}"
    fi
  fi
  log "Using PMG/SpamAssassin runtime identity: ${runtime_user}:${runtime_group}"

  if [ -n "$existing_model" ] && ! is_valid_model_id "$existing_model"; then
    warn_msg "existing model value is invalid or polluted; clearing it before checkpointing"
    existing_model=""
  fi

  save_config_checkpoint() {
    local checkpoint_name
    checkpoint_name="$1"
    log "Saving configuration checkpoint: ${checkpoint_name}"
    write_config \
      "$api_key" \
      "$model" \
      "$existing_timeout" \
      "$existing_high" \
      "$existing_medium" \
      "$existing_low" \
      "$existing_ham" \
      "$existing_body" \
      "$existing_header" \
      "$runtime_user" \
      "$runtime_group" \
      "$logs_enabled" \
      "$stats_enabled"
    apply_permissions
  }

  api_key="$(prompt_secret "OpenRouter API key" "$existing_key")"
  [ -n "$api_key" ] || die "OpenRouter API key is required"
  model="$existing_model"
  save_config_checkpoint "openrouter-api-key"

  choose_model "$api_key" "$existing_model"
  model="$SELECTED_MODEL"
  [ -n "$model" ] || die "OpenRouter model is required"
  is_valid_model_id "$model" || die "OpenRouter model id looks invalid: ${model}"
  save_config_checkpoint "openrouter-model"

  existing_timeout="$(prompt_value "OpenRouter timeout seconds" "$existing_timeout")"
  save_config_checkpoint "timeout"
  existing_high="$(prompt_value "High spam threshold" "$existing_high")"
  save_config_checkpoint "high-threshold"
  existing_medium="$(prompt_value "Medium spam threshold" "$existing_medium")"
  save_config_checkpoint "medium-threshold"
  existing_low="$(prompt_value "Low spam threshold" "$existing_low")"
  save_config_checkpoint "low-threshold"
  existing_ham="$(prompt_value "Confident ham threshold" "$existing_ham")"
  save_config_checkpoint "ham-threshold"
  existing_body="$(prompt_value "Maximum body excerpt characters sent to OpenRouter" "$existing_body")"
  save_config_checkpoint "max-body"
  existing_header="$(prompt_value "Maximum characters per selected header" "$existing_header")"
  save_config_checkpoint "max-header"
  save_config_checkpoint "runtime-identity"

  if confirm "Enable structured logs under ${APP_DIR}/logs?" y; then
    logs_enabled="1"
  else
    logs_enabled="0"
  fi
  save_config_checkpoint "logs-enabled"

  if confirm "Enable aggregate stats under ${APP_DIR}/stats?" y; then
    stats_enabled="1"
  else
    stats_enabled="0"
  fi
  save_config_checkpoint "stats-enabled"
}

backup_existing() {
  local backup_dir timestamp
  timestamp="$(date +%Y%m%d-%H%M%S)"
  backup_dir="${BACKUP_ROOT}/${timestamp}"
  log "Creating backup in ${backup_dir}..." >&2
  mkdir -p "$backup_dir"
  chmod 0700 "$backup_dir"

  for path in "$PLUGIN_DEST" "$SA_CONFIG_DEST" "$CUSTOM_CF" "$CONFIG_FILE" "$VERSION_FILE"; do
    local base
    base="$(basename "$path")"
    if [ -e "$path" ]; then
      cp -a "$path" "${backup_dir}/${base}"
    else
      touch "${backup_dir}/${base}.missing"
    fi
  done

  printf '%s' "$backup_dir"
}

restore_path() {
  local backup_dir path base
  backup_dir="$1"
  path="$2"
  base="$(basename "$path")"

  if [ -e "${backup_dir}/${base}" ]; then
    cp -a "${backup_dir}/${base}" "$path"
  elif [ -e "${backup_dir}/${base}.missing" ]; then
    rm -f "$path"
  fi
}

rollback_from_backup() {
  local backup_dir
  backup_dir="$1"
  warn_msg "rolling back from ${backup_dir}"

  restore_path "$backup_dir" "$PLUGIN_DEST"
  restore_path "$backup_dir" "$SA_CONFIG_DEST"
  restore_path "$backup_dir" "$CUSTOM_CF"
  restore_path "$backup_dir" "$CONFIG_FILE"
  restore_path "$backup_dir" "$VERSION_FILE"
}

trace_installed_state() {
  log "Installed state snapshot:"
  for path in "$APP_DIR" "${APP_DIR}/logs" "${APP_DIR}/stats" "$CONFIG_DIR" "$CONFIG_FILE" "$VERSION_FILE" "$PLUGIN_DEST" "$SA_CONFIG_DEST" "$CUSTOM_CF" "$MANAGER_LINK"; do
    if [ -e "$path" ] || [ -L "$path" ]; then
      ls -ld "$path" 2>/dev/null || true
    else
      log "missing: ${path}"
    fi
  done
}

install_runtime_files() {
  require_release_files
  log "Installing SpamAssassin plugin to ${PLUGIN_DEST}..."
  mkdir -p "$SA_DIR"
  install -m 0644 "$PLUGIN_SRC" "$PLUGIN_DEST"
  log "Installing SpamAssassin config to ${SA_CONFIG_DEST}..."
  install -m 0644 "$SA_CONFIG_SRC" "$SA_CONFIG_DEST"
}

ensure_custom_include() {
  mkdir -p "$SA_DIR"
  touch "$CUSTOM_CF"
  chmod 0644 "$CUSTOM_CF"

  if grep -Fq "include ${SA_CONFIG_DEST}" "$CUSTOM_CF"; then
    log "custom.cf already includes ${SA_CONFIG_DEST}."
    return
  fi

  if grep -Fq "# BEGIN PMG AI FILTER" "$CUSTOM_CF"; then
    warn_msg "custom.cf already contains PMG AI FILTER marker but not the expected include"
    return
  fi

  log "Appending PMG AI Filter include block to ${CUSTOM_CF}..."
  cat >> "$CUSTOM_CF" <<EOF

# BEGIN PMG AI FILTER
include ${SA_CONFIG_DEST}
# END PMG AI FILTER
EOF
}

install_manager_link() {
  log "Installing manager link ${MANAGER_LINK} -> ${APP_DIR}/scripts/setup-pmg.sh..."
  ln -sfn "${APP_DIR}/scripts/setup-pmg.sh" "$MANAGER_LINK"
  chmod 0755 "${APP_DIR}/scripts/setup-pmg.sh"
}

validate_spamassassin() {
  command -v spamassassin >/dev/null 2>&1 || die "spamassassin command not found"
  local lint_output lint_status
  lint_output="$(mktemp)"
  log "Running SpamAssassin validation: spamassassin --lint"
  set +e
  spamassassin --lint 2>&1 | tee "$lint_output"
  lint_status="${PIPESTATUS[0]}"
  set -e

  if [ "$lint_status" -ne 0 ]; then
    rm -f "$lint_output"
    return "$lint_status"
  fi

  if grep -Eiq 'failed to parse plugin|Can.t continue after import errors|Compilation failed in require|BEGIN failed--compilation aborted|warn: plugin: failed' "$lint_output"; then
    warn_msg "SpamAssassin reported a plugin load/compile warning; treating validation as failed"
    rm -f "$lint_output"
    return 1
  fi

  rm -f "$lint_output"
}

restart_pmg_filter() {
  log "Restarting pmg-smtp-filter..."
  systemctl restart pmg-smtp-filter
}

record_version() {
  log "Recording installed version ${INCOMING_VERSION} in ${VERSION_FILE}..."
  printf '%s\n' "$INCOMING_VERSION" > "$VERSION_FILE"
  chmod 0644 "$VERSION_FILE"
}

relocate_to_opt_if_needed() {
  if [ "$APP_DIR" = "$OPT_DIR" ]; then
    return
  fi

  warn_msg "current release path is ${APP_DIR}, recommended path is ${OPT_DIR}"
  if ! confirm "Copy this release to ${OPT_DIR} and continue from there?" y; then
    warn_msg "continuing from ${APP_DIR}; keep this directory for future management commands"
    return
  fi

  if [ -e "$OPT_DIR" ] && [ "$OPT_DIR" != "$APP_DIR" ]; then
    die "${OPT_DIR} already exists; move it aside or unzip the update there"
  fi

  mkdir -p "$(dirname "$OPT_DIR")"
  cp -a "$APP_DIR" "$OPT_DIR"
  exec "${OPT_DIR}/scripts/setup-pmg.sh" "$@"
}

install_action() {
  require_root
  relocate_to_opt_if_needed "$@"
  require_release_files
  install_dependencies
  ensure_directories

  local current_version mode backup_dir
  if [ -r "$VERSION_FILE" ]; then
    current_version="$(tr -d '\r\n' < "$VERSION_FILE")"
  else
    current_version=""
  fi
  if [ -n "$current_version" ] || [ -f "$PLUGIN_DEST" ] || [ -f "$SA_CONFIG_DEST" ]; then
    mode="update"
  else
    mode="install"
  fi

  log "Starting ${mode}. Incoming version: ${INCOMING_VERSION:-unknown}. Installed version: ${current_version:-none}."

  if [ ! -f "$CONFIG_FILE" ]; then
    configure_interactive
  elif [ -z "$(json_get openrouter_api_key '')" ] || ! is_valid_model_id "$(json_get model '')"; then
    log "Existing configuration is incomplete; continuing interactive configuration with saved values as defaults."
    configure_interactive
  elif confirm "Existing configuration found. Reconfigure API key/model/thresholds now?" n; then
    configure_interactive
  else
    apply_permissions
  fi

  backup_dir="$(backup_existing)"
  log "Backup created at ${backup_dir}"

  install_runtime_files
  ensure_custom_include
  install_manager_link
  apply_permissions

  if ! validate_spamassassin; then
    rollback_from_backup "$backup_dir"
    die "SpamAssassin validation failed; previous files restored"
  fi

  if ! restart_pmg_filter; then
    rollback_from_backup "$backup_dir"
    restart_pmg_filter || true
    die "pmg-smtp-filter restart failed; previous files restored"
  fi

  record_version
  trace_installed_state
  log "PMG AI Filter ${mode} complete."
  log "Management command: ${MANAGER_LINK}"
  log "Project directory retained at: ${APP_DIR}"
}

reconfigure_action() {
  require_root
  install_dependencies
  ensure_directories
  configure_interactive

  if validate_spamassassin; then
    restart_pmg_filter
    log "Reconfiguration complete."
  else
    die "SpamAssassin validation failed after reconfigure"
  fi
}

show_config_action() {
  require_root
  [ -r "$CONFIG_FILE" ] || die "configuration not found at ${CONFIG_FILE}"

  perl -MJSON::XS -e '
    my ($file) = @ARGV;
    open my $fh, "<", $file or die "cannot open $file: $!";
    local $/;
    my $config = decode_json(<$fh>);
    $config->{openrouter_api_key} = $config->{openrouter_api_key} ? "REDACTED" : "";
    print JSON::XS->new->canonical->pretty->encode($config);
  ' "$CONFIG_FILE"

  if [ -f "$VERSION_FILE" ]; then
    printf 'installed_version: %s\n' "$(tr -d '\r\n' < "$VERSION_FILE")"
  fi
}

list_models_action() {
  require_root
  install_dependencies

  local api_key tmp
  api_key="$(json_get openrouter_api_key '')"
  api_key="$(prompt_secret "OpenRouter API key for model lookup" "$api_key")"
  [ -n "$api_key" ] || die "OpenRouter API key is required"

  tmp="$(mktemp)"
  fetch_models_json "$api_key" "$tmp" || die "failed to fetch OpenRouter models"

  perl -MJSON::XS -e '
    local $/;
    my $json = decode_json(<STDIN>);
    for my $item (sort { ($a->{id} || "") cmp ($b->{id} || "") } @{$json->{data} || []}) {
      my $id = $item->{id} || next;
      my $name = $item->{name} || "";
      print $name ? "$id - $name\n" : "$id\n";
    }
  ' < "$tmp"
  rm -f "$tmp"
}

test_openrouter_action() {
  require_root
  [ -r "$CONFIG_FILE" ] || die "configuration not found at ${CONFIG_FILE}"

  local tmp_body tmp_response api_key model
  tmp_body="$(mktemp)"
  tmp_response="$(mktemp)"
  api_key="$(json_get openrouter_api_key '')"
  model="$(json_get model '')"
  [ -n "$api_key" ] || die "OpenRouter API key missing from config"
  [ -n "$model" ] || die "model missing from config"

  PMG_MODEL="$model" perl -MJSON::XS -e '
    my $payload = {
      model => $ENV{PMG_MODEL},
      temperature => 0,
      max_tokens => 60,
      response_format => { type => "json_object" },
      messages => [
        { role => "system", content => "Return strict JSON only." },
        { role => "user", content => "Return {\"ok\":true,\"purpose\":\"pmg-ai-filter-test\"}" },
      ],
    };
    print encode_json($payload);
  ' > "$tmp_body"

  curl -fsS --connect-timeout 10 --max-time "$(json_get timeout_seconds 3)" \
    -H "Authorization: Bearer ${api_key}" \
    -H "Content-Type: application/json" \
    -d @"$tmp_body" \
    "$OPENROUTER_CHAT_URL" \
    -o "$tmp_response"

  perl -MJSON::XS -e '
    local $/;
    my $raw = <STDIN>;
    my $json = decode_json($raw);
    my $content = $json->{choices}[0]{message}{content} || "";
    print "OpenRouter response content:\n$content\n";
  ' < "$tmp_response"

  rm -f "$tmp_body" "$tmp_response"
}

validate_action() {
  require_root
  validate_spamassassin
}

remove_custom_include() {
  [ -f "$CUSTOM_CF" ] || return
  perl -0pi -e 's/\n?# BEGIN PMG AI FILTER\ninclude \Q\/etc\/mail\/spamassassin\/pmg-ai-filter.cf\E\n# END PMG AI FILTER\n?/\n/s' "$CUSTOM_CF"
}

uninstall_action() {
  require_root
  local backup_dir

  if ! confirm "Uninstall PMG AI Filter from SpamAssassin?" n; then
    log "Uninstall cancelled."
    return
  fi

  backup_dir="$(backup_existing)"
  remove_custom_include
  rm -f "$PLUGIN_DEST" "$SA_CONFIG_DEST" "$MANAGER_LINK"

  if ! validate_spamassassin; then
    rollback_from_backup "$backup_dir"
    die "SpamAssassin validation failed after uninstall changes; previous files restored"
  fi

  restart_pmg_filter
  log "Plugin removed. Backup created at ${backup_dir}."

  if confirm "Remove ${CONFIG_DIR} including config/backups?" n; then
    rm -rf "$CONFIG_DIR"
  fi

  if confirm "Remove ${APP_DIR} including logs/stats and release files?" n; then
    case "$APP_DIR" in
      /opt/pmg-ai-filter)
        rm -rf "$APP_DIR"
        ;;
      *)
        warn_msg "refusing to remove non-standard app directory: ${APP_DIR}"
        ;;
    esac
  fi
}

main() {
  local action
  action="${1:-help}"
  shift || true

  init_trace "$action"

  case "$action" in
    install|update)
      install_action "$action" "$@"
      ;;
    reconfigure)
      reconfigure_action "$@"
      ;;
    list-models)
      list_models_action "$@"
      ;;
    test-openrouter)
      test_openrouter_action "$@"
      ;;
    show-config)
      show_config_action "$@"
      ;;
    validate)
      validate_action "$@"
      ;;
    uninstall)
      uninstall_action "$@"
      ;;
    help|-h|--help)
      usage
      ;;
    *)
      usage
      die "unknown action: ${action}"
      ;;
  esac
}

main "$@"
