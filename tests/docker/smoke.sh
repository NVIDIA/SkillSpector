#!/bin/sh
set -eu

IMAGE="${SKILLSPECTOR_DOCKER_IMAGE:-skillspector}"
REPO_DIR="${SKILLSPECTOR_REPO_DIR:-$(pwd)}"
LOCAL_REPORT="${SKILLSPECTOR_DOCKER_LOCAL_REPORT:-.skillspector-docker-smoke.json}"
GITHUB_REPORT="${SKILLSPECTOR_DOCKER_GITHUB_REPORT:-.skillspector-docker-github-smoke.json}"
GITHUB_URL="${SKILLSPECTOR_DOCKER_GITHUB_URL:-https://github.com/octocat/Hello-World}"
GITHUB_EXPECTED_COMPONENT="${SKILLSPECTOR_DOCKER_GITHUB_EXPECTED_COMPONENT:-README}"

run() {
  printf "\n>> %s\n" "$*"
  "$@"
  return
}

validate_json_report() {
  report_path="$1"

  test -s "${REPO_DIR}/${report_path}"
  docker run --rm -i --entrypoint python "${IMAGE}" -m json.tool <"${REPO_DIR}/${report_path}" >/dev/null
  return
}

assert_report_contains_component() {
  report_path="$1"
  expected_component="$2"

  docker run --rm -i --entrypoint python "${IMAGE}" \
    -c 'import json, sys; data = json.load(sys.stdin); expected = sys.argv[1]; assert any(c.get("path") == expected for c in data.get("components", [])), f"missing component: {expected}"' \
    "${expected_component}" <"${REPO_DIR}/${report_path}"
  return
}

scan_github_url() {
  printf '\n>> Scanning %s into %s\n' "${GITHUB_URL}" "${GITHUB_REPORT}"

  set +e
  docker run --rm "${IMAGE}" scan "${GITHUB_URL}" \
    --no-llm --format json >"${REPO_DIR}/${GITHUB_REPORT}"
  github_scan_status="$?"
  set -e

  if [ "${github_scan_status}" -ne 0 ] && [ "${github_scan_status}" -ne 1 ]; then
    echo "GitHub URL scan failed with exit code ${github_scan_status}"
    exit "${github_scan_status}"
  fi

  validate_json_report "${GITHUB_REPORT}"
  assert_report_contains_component "${GITHUB_REPORT}" "${GITHUB_EXPECTED_COMPONENT}"
  echo "GitHub URL scan completed with accepted exit code ${github_scan_status}"
  return
}

run docker run --rm "${IMAGE}" --version
run docker run --rm --entrypoint git "${IMAGE}" --version

run docker run --rm --entrypoint python "${IMAGE}" -c 'import os; assert os.geteuid() != 0'
docker run --rm -v "${REPO_DIR}/tests/fixtures/safe_skill:/scan:ro" "${IMAGE}" scan /scan \
  --no-llm --format json >"${REPO_DIR}/${LOCAL_REPORT}"
validate_json_report "${LOCAL_REPORT}"

scan_github_url
