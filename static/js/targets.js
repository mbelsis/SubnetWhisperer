/* Target selection over the Host Repository (templates/_targets.html): shows the matching
   fields and a live "These commands will run on N hosts" line. */
(function () {
    'use strict';

    function selected(select) {
        return select ? Array.from(select.selectedOptions).map(o => o.value) : [];
    }

    function read(picker) {
        const q = s => picker.querySelector(s);
        const mode = q('.tsel-mode').value;
        const tagMode = q('input[name="tsel_tag_mode"]:checked');
        return {
            mode: mode,
            tags: selected(q('#tsel_tags')),
            tag_mode: tagMode ? tagMode.value : 'any',
            except_tags: selected(q('#tsel_except')),
            hosts: q('#tsel_hosts').value
        };
    }

    function escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }

    function setup(picker) {
        const modeSelect = picker.querySelector('.tsel-mode');
        const tagsBox = picker.querySelector('.tsel-tags-box');
        const hostsBox = picker.querySelector('.tsel-hosts-box');
        const out = picker.querySelector('.tsel-count');
        const verb = picker.dataset.verb || 'These commands will run on';
        let timer = null;
        let seq = 0;

        function showFields() {
            tagsBox.classList.toggle('d-none', modeSelect.value !== 'tags');
            hostsBox.classList.toggle('d-none', modeSelect.value !== 'hosts');
        }

        function refresh() {
            const mine = ++seq;
            apiFetch(picker.dataset.countUrl, { method: 'POST', json: read(picker) }).then(res => {
                const data = res && res.data;
                if (mine !== seq || !data) return;
                if (!res.ok) { out.textContent = data.error || 'Could not count the hosts.'; return; }
                if (data.problem) {
                    out.className = 'alert alert-secondary mt-3 mb-0 tsel-count';
                    out.textContent = data.problem;
                    picker.dataset.count = '0';
                    return;
                }
                picker.dataset.count = String(data.count);
                let html = '<strong>' + escapeHtml(verb) + ' ' + data.count + ' host' + (data.count === 1 ? '' : 's') + '.</strong>';
                if (data.sample && data.sample.length) {
                    html += ' <span class="small">' + data.sample.map(escapeHtml).join(', ') + (data.count > data.sample.length ? ', …' : '') + '</span>';
                }
                const notes = [];
                if (data.protected) notes.push(data.protected + ' protected host' + (data.protected === 1 ? '' : 's') + ' left out');
                if (data.disabled) notes.push(data.disabled + ' disabled host' + (data.disabled === 1 ? '' : 's') + ' left out');
                if (data.excluded) notes.push(data.excluded + ' left out by the except tags');
                if (data.unknown && data.unknown.length) notes.push('not in the Host Repository: ' + data.unknown.join(', '));
                if (notes.length) html += '<br><span class="small">' + escapeHtml(notes.join('; ')) + '</span>';
                if (data.list_url) html += ' <a class="small" href="' + escapeHtml(data.list_url) + '" target="_blank">see the list</a>';
                out.className = 'alert mt-3 mb-0 tsel-count ' + (data.count && !(data.unknown && data.unknown.length) ? 'alert-info' : 'alert-warning');
                out.innerHTML = html;
            }).catch(() => {
                out.textContent = 'Could not count the hosts.';
            });
        }

        function later() {
            clearTimeout(timer);
            timer = setTimeout(refresh, 300);
        }

        picker.addEventListener('change', () => { showFields(); later(); });
        picker.querySelector('#tsel_hosts').addEventListener('input', later);
        showFields();
        refresh();
    }

    window.readTargetSelection = function (picker) { return read(picker); };
    document.querySelectorAll('.target-picker').forEach(setup);
})();
