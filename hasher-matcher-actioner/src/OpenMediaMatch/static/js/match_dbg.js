// Copyright (c) Meta Platforms, Inc. and affiliates.

var OMM = OMM || {};

OMM.match_dbg = {
    resultsById: {},

    onFileChange: (id) => {
        const form = document.getElementById(id + "-file-upload");
        const container = document.getElementById(id + "-img");
        const dest_div = document.getElementById(id + "-signals");

        if (!('files' in form) || form.files.length !== 1) {
            return;
        }
        dest_div.replaceChildren();
        const formData = new FormData();
        const file = form.files[0];
        formData.append("photo", file);

        const reader = new FileReader();
        reader.onload = () => {
            const imgUrl = reader.result;
            const img = new Image();
            img.src = imgUrl;
            img.style = "max-width: 100%;"
            container.replaceChildren(img);
        };
        reader.readAsDataURL(file);

        fetch('/h/hash', {
            method: 'POST',
            body: formData
        })
            .then(response => {
                if (!response.ok) throw new Error(`HTTP ${response.status}`);
                return response.json();
            })
            .then(data => {
                if (form.files[0] !== file) return;
                // Handle the response from the server here
                OMM.match_dbg.renderHashResult(id, data);
                OMM.match_dbg.resultsById[id] = data;

                if (Object.keys(OMM.match_dbg.resultsById).length === 2) {
                    OMM.match_dbg.fetchDistance(...Object.values(OMM.match_dbg.resultsById));
                }
            })
            .catch(error => {
                console.error('Error:', error);
                if (form.files[0] === file) dest_div.textContent = 'Could not compute signals for this image.';
            });
        
        
    },
    renderHashResult: (id, result) => {
        const heading = document.createElement('h4');
        heading.textContent = 'Submitted signals';
        const list = document.createElement('ul');
        const template = document.getElementById('match-dbg-signal');
        for (const [type, value] of Object.entries(result)) {
            const item = template.content.firstElementChild.cloneNode(true);
            item.querySelector('[data-signal-type]').textContent = type;
            const copy = item.querySelector('[data-copy-signal]');
            copy.textContent = value;
            copy.onclick = () => navigator.clipboard.writeText(value);

            const find = item.querySelector('[data-find-matches]');
            const output = item.querySelector('[data-bank-results]');
            find.disabled = !value;
            find.onclick = () => OMM.match_dbg.findBankMatches(type, value, find, output);
            list.append(item);
        }
        document.getElementById(id + '-signals').replaceChildren(heading, list);
    },

    findBankMatches: async (type, value, button, output) => {
        const query = new URLSearchParams({
            signal_type: type,
            signal: value,
            include_matched_signal: 'true',
        });
        button.disabled = true;
        output.textContent = 'Looking up bank matches…';
        try {
            const response = await fetch('/m/lookup?' + query);
            if (!response.ok) throw new Error(`HTTP ${response.status}`);
            const banks = await response.json();
            const list = document.createElement('ul');
            list.className = 'list-unstyled';
            for (const [bank, matches] of Object.entries(banks)) {
                for (const match of matches) {
                    const item = document.createElement('li');
                    item.className = 'mt-2';
                    const summary = document.createElement('div');
                    summary.textContent = `${bank} · Content ID ${match.bank_content_id} · Distance ${match.distance}`;
                    const stored = document.createElement('code');
                    stored.className = 'text-break';
                    stored.textContent = match.matched_signal ?? 'Unavailable';
                    item.append(summary, 'Stored signal: ', stored);
                    list.append(item);
                }
            }
            if (list.childElementCount) {
                output.replaceChildren(list);
            } else {
                output.textContent = 'No matching bank entries.';
            }
        } catch (error) {
            console.error('Bank lookup failed:', error);
            output.textContent = 'Bank lookup failed. Try again.';
        } finally {
            button.disabled = false;
        }
    },
    copyHash: (id, hash_text) => {
        const src = document.getElementById(id);
        navigator.clipboard.writeText(hash_text)
        src.toolti
    },

    fetchDistance: (results1, results2) => {
        const body = Object.keys(results1)
            .filter(key => key in results2)
            .reduce((obj,key) =>({
                ...obj,
                [key]: [results1[key], results2[key]]
            }), {})

        fetch('/m/compare', {
            method: 'POST',
            body: JSON.stringify(body),
            headers: {
                'Content-Type': 'application/json'
            }
        })
            .then(response => response.json())
            .then(data => {
                const resultsListContainer = document.getElementById("match-dbg-distance-results");
                const resultsListEntries = Object.entries(data).map(([algoName, [isMatch, details]]) => {
                    return `<tr>
                        <td>${algoName}</td>
                        <td>${isMatch ? "✅ Yes" : "❌ No"}</td>
                        <td>${details.distance}</td>
                    </tr>`
                }).join('');

                resultsListContainer.innerHTML = resultsListEntries;

                document.getElementById("match-dbg-distance-container").removeAttribute("hidden");
            })
            .catch(error => {
                console.error('Error:', error);
            });
        
    }
};
