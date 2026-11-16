package ui

import "testing"

// Pure helpers of upstream.js (image import, upstream watches), run in
// node (skipped when node is not installed).
func TestUpstreamHelpers(t *testing.T) {
	src := jsDeclsFrom(t, "static/upstream.js", "parseImageSource", "importState", "platformChoice", "watchNews", "watchSource")
	runNode(t, src+`
const fail = (m) => { console.log(m); process.exit(1); };
const eq = (a, b, msg) => { if (JSON.stringify(a) !== JSON.stringify(b)) fail(msg + ': ' + JSON.stringify(a) + ' != ' + JSON.stringify(b)); };
const dg = 'sha256:' + '0123456789abcdef'.repeat(4);
eq(parseImageSource('nginx:1.27'), { registry: 'docker.io', repository: 'library/nginx', tag: '1.27', digest: '', target: 'nginx' }, 'official image');
eq(parseImageSource(' docker.io/bitnami/redis ').target, 'bitnami/redis', 'docker hub user image, default tag');
eq(parseImageSource('docker.io/bitnami/redis').tag, 'latest', 'latest');
eq(parseImageSource('index.docker.io/library/alpine:3').registry, 'docker.io', 'index.docker.io alias');
eq(parseImageSource('ghcr.io/org/app@' + dg), { registry: 'ghcr.io', repository: 'org/app', tag: '', digest: dg, target: 'org/app' }, 'by digest');
eq(parseImageSource('localhost:5000/team/app:dev').registry, 'localhost:5000', 'registry with port');
eq(parseImageSource('https://quay.io/org/app:v1').registry, 'quay.io', 'https prefix');
for (const bad of ['', 'http://x/y', 'Nginx', 'nginx:bad tag', 'nginx@sha256:12', 'a?b']) {
  if (!parseImageSource(bad).error) fail('accepted ' + JSON.stringify(bad));
}
eq(importState({ status: 'running', bytes_total: 200, bytes_done: 50 }), { label: 'импортируется', cls: 'scan running', active: true, percent: 25 }, 'running');
eq(importState({ status: 'done', bytes_total: 0 }).percent, 100, 'done');
eq(importState({ status: 'running', bytes_total: 10, bytes_done: 10 }).percent, 99, 'running never shows 100');
eq(importState({ status: 'failed' }).active, false, 'failed');
eq(platformChoice(['linux/amd64', 'linux/arm64'], ['linux/amd64', 'linux/arm64']), 'all', 'every platform');
eq(platformChoice(['linux/amd64', 'linux/arm64'], ['linux/arm64']), ['linux/arm64'], 'subset');
eq(platformChoice([], []), 'all', 'single-platform image');
eq(watchNews({ new_version: '1.28', policy: 'semver' }), 'Доступна новая версия 1.28', 'semver news');
eq(watchNews({ new_version: 'latest@sha256:x', policy: 'digest', current: 'latest' }), 'Тег latest обновлён в исходном реестре', 'digest news');
eq(watchNews({ new_version: '' }), '', 'up to date');
eq(watchSource({ kind: 'image', upstream: 'docker.io/library/nginx', current: '1.27' }), 'docker.io/library/nginx:1.27', 'image source');
eq(watchSource({ kind: 'package', upstream: '' }), 'Anchorage (новые публикации)', 'hosted package');
setLang('en');
eq(watchNews({ new_version: '2.0', policy: 'semver' }), 'New version 2.0 is available', 'en');
console.log('ok');
`)
}
