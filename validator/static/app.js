(function() {
    'use strict';

    // DOM elements
    const form = document.getElementById('validate-form');
    const domainInput = document.getElementById('domain-input');
    const modeSelect = document.getElementById('mode-select');
    const typeSelect = document.getElementById('type-select');
    const validateBtn = document.getElementById('validate-btn');
    const statusEl = document.getElementById('status');
    const statusTextEl = statusEl.querySelector('.status-text');
    const resultsEl = document.getElementById('results');
    const queryNameEl = document.getElementById('query-name');
    const resultBadgesEl = document.getElementById('result-badges');
    const chainVisualizationEl = document.getElementById('chain-visualization');
    const durationValueEl = document.getElementById('duration-value');
    const zonesCountEl = document.getElementById('zones-count');
    const zoneTabsEl = document.getElementById('zone-tabs');
    const zoneContentEl = document.getElementById('zone-content');
    const rawJsonEl = document.getElementById('raw-json');
    const copyLinkBtn = document.getElementById('copy-link-btn');

    // Record types the API accepts (mirrors the type-select options). An invalid
    // URL value must not silently select a different non-A type (R-049).
    const SUPPORTED_TYPES = ['A','AAAA','MX','TXT','NS','SOA','CNAME','CAA','SRV','PTR','NAPTR','SPF'];

    // State
    let currentResult = null;
    let selectedZone = null;
    let eventSource = null;
    let currentDepth = 0;
    let seenZones = new Set();
    let inCnameChain = false;
    // Latest zone result per zone, and the per-name record validations that
    // belong to each zone (a zone can serve several names in one validation
    // when an alias stays in-zone) — reconciled from every zone event and
    // from the final complete payload (RA6X-022).
    let zoneResults = {};
    let zoneRecords = {};

    // Initialize
    function init() {
        form.addEventListener('submit', handleSubmit);

        // Example domain buttons
        document.querySelectorAll('.example-btn').forEach(function(btn) {
            btn.addEventListener('click', function() {
                var domain = this.getAttribute('data-domain');
                domainInput.value = domain;
                startValidation(domain, modeSelect.value, typeSelect.value);
            });
        });

        // Copy link button
        if (copyLinkBtn) {
            copyLinkBtn.addEventListener('click', copyLink);
        }

        // Check for domain in URL
        const params = new URLSearchParams(window.location.search);
        const domain = params.get('domain');
        const mode = params.get('mode');
        if (mode === 'quick' || mode === 'extended') {
            modeSelect.value = mode;
        }
        const type = (params.get('type') || '').toUpperCase();
        if (type && SUPPORTED_TYPES.indexOf(type) !== -1) {
            typeSelect.value = type;
        }
        if (domain) {
            domainInput.value = domain;
            startValidation(domain, modeSelect.value, typeSelect.value);
        }
    }

    // Copy current URL to clipboard
    function copyLink() {
        navigator.clipboard.writeText(window.location.href).then(function() {
            copyLinkBtn.classList.add('copied');
            setTimeout(function() {
                copyLinkBtn.classList.remove('copied');
            }, 1500);
        }).catch(function(err) {
            console.error('Failed to copy:', err);
        });
    }

    // Update URL without reloading
    function updateURL(domain, mode, type) {
        const url = new URL(window.location);
        url.searchParams.set('domain', domain);
        if (mode) {
            url.searchParams.set('mode', mode);
        }
        if (type && type !== 'A') {
            url.searchParams.set('type', type);
        } else {
            url.searchParams.delete('type');
        }
        if (url.search === window.location.search) {
            return;
        }
        history.pushState({}, '', url);
    }

    // Handle form submission
    function handleSubmit(e) {
        e.preventDefault();
        const domain = domainInput.value.trim();
        if (!domain) return;

        startValidation(domain, modeSelect.value, typeSelect.value);
    }

    // Start validation via SSE
    function startValidation(domain, mode, type) {
        if (!type || SUPPORTED_TYPES.indexOf(type) === -1) {
            type = 'A';
        }
        updateURL(domain, mode, type);

        // Cancel any existing connection
        if (eventSource) {
            eventSource.close();
        }

        // Reset UI
        resetResults();
        showStatus('loading', 'Validating ' + domain + '...');
        validateBtn.disabled = true;

        // Connect to SSE endpoint (relative URL for path prefix support)
        const sseUrl = 'validate?domain=' + encodeURIComponent(domain) + '&mode=' + encodeURIComponent(mode) + '&type=' + encodeURIComponent(type);
        eventSource = new EventSource(sseUrl);

        eventSource.addEventListener('start', function(e) {
            const data = safeJSONParse(e.data);
            if (!data) return;
            queryNameEl.textContent = data.domain;
            resultsEl.classList.remove('hidden');
        });

        eventSource.addEventListener('zone', function(e) {
            const data = safeJSONParse(e.data);
            if (!data) return;
            addZoneCard(data.zone, data.status, data.zone_result);
        });

        eventSource.addEventListener('progress', function(e) {
            const data = safeJSONParse(e.data);
            if (!data) return;
            showStatus('loading', 'Validating ' + data.zone + ' (' + data.action + ')...');
        });

        eventSource.addEventListener('warning', function(e) {
            const data = safeJSONParse(e.data);
            if (!data) return;
            console.warn('Warning:', data.message);
        });

        eventSource.addEventListener('cname', function(e) {
            const data = safeJSONParse(e.data);
            if (!data) return;
            addCNAMEIndicator(data.source, data.target);
        });

        eventSource.addEventListener('error', function(e) {
            if (e.data) {
                const data = safeJSONParse(e.data);
                if (data && data.fatal) {
                    showStatus('error', data.message || 'Validation error');
                    eventSource.close();
                    validateBtn.disabled = false;
                }
            } else {
                // Connection error
                showStatus('error', 'Connection lost');
                validateBtn.disabled = false;
            }
        });

        eventSource.addEventListener('complete', function(e) {
            const data = safeJSONParse(e.data);
            if (!data) {
                showStatus('error', 'Invalid response from server');
                validateBtn.disabled = false;
                return;
            }
            completeValidation(data);
            eventSource.close();
            validateBtn.disabled = false;
        });

        eventSource.onerror = function() {
            if (eventSource.readyState === EventSource.CLOSED) {
                validateBtn.disabled = false;
            }
        };
    }

    // Reset results UI
    function resetResults() {
        currentResult = null;
        selectedZone = null;
        currentDepth = 0;
        seenZones = new Set();
        inCnameChain = false;
        zoneResults = {};
        zoneRecords = {};
        chainVisualizationEl.innerHTML = '';
        zoneTabsEl.innerHTML = '';
        zoneContentEl.innerHTML = '';
        resultBadgesEl.innerHTML = '';
        rawJsonEl.textContent = '';
        durationValueEl.textContent = '-';
        zonesCountEl.textContent = '-';
        resultsEl.classList.add('hidden');
        hideStatus();
    }

    // Show status message
    function showStatus(type, message) {
        statusEl.className = 'status ' + type;
        if (statusTextEl) {
            statusTextEl.textContent = message;
        } else {
            statusEl.textContent = message;
        }
    }

    // Hide status message
    function hideStatus() {
        statusEl.className = 'status';
        if (statusTextEl) {
            statusTextEl.textContent = '';
        } else {
            statusEl.textContent = '';
        }
    }

    // Build tree indent string
    function getIndent(depth) {
        if (depth === 0) return '';
        var indent = '';
        for (var i = 0; i < depth - 1; i++) {
            indent += '    ';
        }
        indent += '\u2514\u2500\u2500 '; // └──
        return indent;
    }

    // Remember a per-name record validation for its zone (RA6X-022).
    function rememberRecord(zone, rv) {
        if (!rv) return;
        var list = zoneRecords[zone] || [];
        var name = rv.name || '';
        for (var i = 0; i < list.length; i++) {
            if ((list[i].name || '') === name) {
                list[i] = rv;
                zoneRecords[zone] = list;
                return;
            }
        }
        list.push(rv);
        zoneRecords[zone] = list;
    }

    // Reconcile an already-rendered zone card/tab with a newer zone result:
    // a later zone event (the leaf zone is re-sent once its record validation
    // exists) or the final complete payload (RA6X-022).
    function updateZoneCard(zone, status, zoneResult) {
        if (zoneResult) {
            zoneResults[zone] = zoneResult;
            rememberRecord(zone, zoneResult.record_validation);
        }
        var item = chainVisualizationEl.querySelector('.zone-item[data-zone="' + CSS.escape(zone) + '"]');
        if (item) {
            item.className = 'zone-item ' + status;
            item.setAttribute('aria-label', 'Zone ' + zone + ' status ' + status);
            var icon = item.querySelector('.zone-status-icon');
            if (icon) {
                icon.className = 'zone-status-icon ' + status;
                icon.textContent = getStatusIcon(status);
            }
            if (zoneResult) {
                item.dataset.result = JSON.stringify(zoneResult);
            }
        }
        if (selectedZone === zone && zoneResults[zone]) {
            showZoneDetails(zoneResults[zone]);
        }
    }

    // Add zone item to tree visualization
    function addZoneCard(zone, status, zoneResult) {
        // A zone already rendered (a repeated leaf event, or a zone reused by a
        // nested CNAME chain) is reconciled in place rather than duplicated.
        if (seenZones.has(zone)) {
            updateZoneCard(zone, status, zoneResult);
            return;
        }
        seenZones.add(zone);
        if (zoneResult) {
            zoneResults[zone] = zoneResult;
            rememberRecord(zone, zoneResult.record_validation);
        }

        // Create tree item
        var item = document.createElement('div');
        item.className = 'zone-item ' + status;
        item.setAttribute('role', 'button');
        item.setAttribute('tabindex', '0');
        item.setAttribute('aria-label', 'Zone ' + zone + ' status ' + status);
        item.dataset.zone = zone;

        // Zone name (display friendly)
        var displayName = zone === '.' ? '.' : zone;

        // Build item HTML
        var html = '<span class="zone-indent" aria-hidden="true">' + getIndent(currentDepth) + '</span>';
        html += '<span class="zone-status-icon ' + status + '">' + getStatusIcon(status) + '</span>';
        html += '<span class="zone-name">' + escapeHtml(displayName) + '</span>';
        if (zoneResult && zoneResult.query_time_ns) {
            html += '<span class="zone-rtt">' + formatRTT(zoneResult.query_time_ns) + '</span>';
        }
        item.innerHTML = html;

        // Store zone result
        if (zoneResult) {
            item.dataset.result = JSON.stringify(zoneResult);
        }

        // Click handler — always shows the LATEST result for the zone
        item.addEventListener('click', function() {
            selectZone(zone);
        });
        item.addEventListener('keydown', function(e) {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                selectZone(zone);
            }
        });

        chainVisualizationEl.appendChild(item);

        // Add tab
        var tab = document.createElement('button');
        tab.className = 'zone-tab';
        tab.id = 'zone-tab-' + zoneTabsEl.children.length;
        tab.setAttribute('role', 'tab');
        tab.setAttribute('aria-controls', 'zone-content');
        tab.setAttribute('aria-selected', 'false');
        tab.setAttribute('tabindex', '-1');
        tab.textContent = zone === '.' ? 'root' : zone.replace(/\.$/, '');
        tab.dataset.zone = zone;
        tab.addEventListener('click', function() {
            selectZone(zone);
        });
        tab.addEventListener('keydown', handleZoneTabKeydown);
        zoneTabsEl.appendChild(tab);

        // Auto-select first zone
        if (!selectedZone) {
            selectZone(zone);
        }

        // Increment depth for next zone
        currentDepth++;
    }

    // Select a zone to show details
    function selectZone(zone) {
        selectedZone = zone;

        // Update tree item selection
        document.querySelectorAll('.zone-item').forEach(function(item) {
            item.classList.toggle('selected', item.dataset.zone === zone);
        });

        // Update tab selection
        document.querySelectorAll('.zone-tab').forEach(function(tab) {
            var isSelected = tab.dataset.zone === zone;
            tab.classList.toggle('active', isSelected);
            tab.setAttribute('aria-selected', isSelected ? 'true' : 'false');
            tab.setAttribute('tabindex', isSelected ? '0' : '-1');
            if (isSelected) {
                zoneContentEl.setAttribute('aria-labelledby', tab.id);
            }
        });

        // Show zone details (latest known result)
        if (zoneResults[zone]) {
            showZoneDetails(zoneResults[zone]);
        }
    }

    // Show zone details
    function showZoneDetails(zoneResult) {
        let html = '';

        // Status
        html += '<div class="zone-status-header">';
        html += '<span class="badge ' + zoneResult.status + '">' + zoneResult.status + '</span>';
        html += '</div>';

        // Nameservers
        if (zoneResult.nameservers && zoneResult.nameservers.length > 0) {
            html += '<h4>Nameservers</h4>';
            html += '<ul class="ns-list">';
            zoneResult.nameservers.forEach(function(ns) {
                if (ns.addresses && ns.addresses.length > 0) {
                    ns.addresses.forEach(function(addr) {
                        // A per-address status is a verdict on THIS server's own
                        // answer against the authenticated chain (RA6X-018):
                        // secure = its DNSKEY RRset and signature verified;
                        // bogus = it answered but disagreed or failed to verify;
                        // indeterminate = it did not answer; validating = not judged.
                        html += '<li class="ns-item">';
                        html += '<span class="ns-status ' + getStatusClass(addr.status) + '" title="' + escapeHtml(addr.status) + '">' + getStatusIcon(addr.status) + '</span>';
                        html += '<span class="ns-name">' + escapeHtml(ns.name) + '</span>';
                        html += '<span class="ns-ip">(' + escapeHtml(addr.ip) + ')</span>';
                        if (addr.rtt_ns) {
                            html += '<span class="ns-rtt">' + formatRTT(addr.rtt_ns) + '</span>';
                        }
                        if (addr.error) {
                            html += '<span class="ns-error">' + escapeHtml(addr.error) + '</span>';
                        }
                        html += '</li>';
                    });
                } else {
                    html += '<li class="ns-item">';
                    html += '<span class="ns-name">' + escapeHtml(ns.name) + '</span>';
                    html += '</li>';
                }
            });
            html += '</ul>';
        }

        // DNSKEY records
        if (zoneResult.dnskey && zoneResult.dnskey.length > 0) {
            html += '<h4>DNSKEY Records</h4>';
            zoneResult.dnskey.forEach(function(key) {
                html += '<div class="record-card">';
                html += '<div class="record-header">';
                html += '<span class="record-type">' + (key.is_ksk ? 'KSK' : 'ZSK') + '</span>';
                html += '<span class="record-tag">Tag: ' + key.key_tag + '</span>';
                html += '</div>';
                html += '<div class="record-data">' + escapeHtml(key.public_key.substring(0, 50)) + '...</div>';
                html += '<div class="record-meta">Algorithm: ' + escapeHtml(algorithmLabel(key.algorithm)) + ' | Flags: ' + key.flags + '</div>';
                html += '</div>';
            });
        }

        // DS records
        if (zoneResult.ds && zoneResult.ds.length > 0) {
            html += '<h4>DS Records (from parent)</h4>';
            zoneResult.ds.forEach(function(ds) {
                var rdapMatch = checkRDAPMatch(ds, zoneResult.rdap_secure_dns);
                html += '<div class="record-card">';
                html += '<div class="record-header">';
                html += '<span class="record-type">DS</span>';
                html += '<span class="record-tag">Tag: ' + ds.key_tag + '</span>';
                if (rdapMatch !== null) {
                    html += rdapMatch ?
                        '<span class="rdap-badge match">RDAP \u2713</span>' :
                        '<span class="rdap-badge mismatch">RDAP \u2717</span>';
                }
                html += '</div>';
                html += '<div class="record-data">' + escapeHtml(ds.digest.substring(0, 50)) + '...</div>';
                html += '<div class="record-meta">Algorithm: ' + escapeHtml(algorithmLabel(ds.algorithm)) + ' | Digest Type: ' + ds.digest_type + '</div>';
                html += '</div>';
            });

            // Show RDAP-only DS records (if any don't appear in DNS)
            if (zoneResult.rdap_secure_dns && zoneResult.rdap_secure_dns.ds_data) {
                var rdapOnly = getRDAPOnlyDS(zoneResult.ds, zoneResult.rdap_secure_dns.ds_data);
                rdapOnly.forEach(function(ds) {
                    html += '<div class="record-card rdap-only">';
                    html += '<div class="record-header">';
                    html += '<span class="record-type">DS</span>';
                    html += '<span class="record-tag">Tag: ' + ds.key_tag + '</span>';
                    html += '<span class="rdap-badge warning">RDAP only</span>';
                    html += '</div>';
                    html += '<div class="record-data">' + escapeHtml(ds.digest.substring(0, 50)) + '...</div>';
                    html += '<div class="record-meta">Algorithm: ' + escapeHtml(algorithmLabel(ds.algorithm)) + ' | Digest Type: ' + ds.digest_type + ' | <em>Not in DNS</em></div>';
                    html += '</div>';
                });
            }

            // Show RDAP status summary
            if (zoneResult.rdap_secure_dns) {
                html += '<div class="rdap-summary">';
                var rdap = zoneResult.rdap_secure_dns;
                if (rdap.error) {
                    html += '<span class="rdap-status warning">RDAP: ' + escapeHtml(rdap.error) + '</span>';
                } else if (rdap.ds_match === 'full') {
                    html += '<span class="rdap-status success">RDAP: All DS records match registry database</span>';
                } else if (rdap.ds_match === 'partial') {
                    html += '<span class="rdap-status warning">RDAP: Partial DS record match with registry</span>';
                } else if (rdap.ds_match === 'none') {
                    html += '<span class="rdap-status error">RDAP: DS records do not match registry database</span>';
                } else if (rdap.ds_match === 'unsigned') {
                    html += '<span class="rdap-status warning">RDAP: Registry reports domain as unsigned</span>';
                } else if (rdap.ds_match === 'no_rdap') {
                    html += '<span class="rdap-status muted">RDAP: Not available for this domain</span>';
                }
                html += '</div>';
            }
        }

        // RRSIG records
        if (zoneResult.rrsig && zoneResult.rrsig.length > 0) {
            html += '<h4>RRSIG Records</h4>';
            zoneResult.rrsig.forEach(function(rrsig) {
                var validityClass = rrsig.is_valid ? 'secure' : (rrsig.is_expired ? 'error' : 'warning');
                var validityText = rrsig.is_valid ? 'Valid' : (rrsig.is_expired ? 'Expired' : 'Not yet valid');
                html += '<div class="record-card">';
                html += '<div class="record-header">';
                html += '<span class="record-type">RRSIG (' + getTypeName(rrsig.type_covered) + ')</span>';
                html += '<span class="record-tag ns-status ' + validityClass + '">' + validityText + '</span>';
                html += '</div>';
                html += '<div class="record-data">';
                html += 'Signer: ' + escapeHtml(rrsig.signer_name) + '<br>';
                html += 'Key Tag: ' + rrsig.key_tag;
                html += '</div>';
                html += '<div class="record-meta">';
                html += 'Valid: ' + formatDate(rrsig.inception) + ' to ' + formatDate(rrsig.expiration);
                html += ' | Algorithm: ' + escapeHtml(algorithmLabel(rrsig.algorithm));
                html += '</div>';
                html += '</div>';
            });
        }

        // DS Validation (from parent)
        if (zoneResult.ds_validation) {
            var dsv = zoneResult.ds_validation;
            html += '<h4>DS Signature Verification</h4>';
            html += '<div class="record-card">';
            html += '<div class="record-data">';
            if (dsv.rrsig_verified) {
                html += '<span class="ns-status secure">\u2713</span> DS RRSIG cryptographically verified by parent key tag ' + dsv.parent_signing_key;
            } else if (dsv.error) {
                html += '<span class="ns-status error">\u2717</span> ' + escapeHtml(dsv.error);
            } else {
                html += '<span class="ns-status warning">\u26A0</span> DS RRSIG not verified';
            }
            html += '</div>';
            html += '<div class="record-meta">Parent: ' + escapeHtml(dsv.parent_zone) + ' | DS count: ' + dsv.ds_count + '</div>';
            html += '</div>';
        }

        // Record Validation (actual record RRSIG), one entry per queried name
        // in this zone (RA6X-022). Denial, wildcard and per-server diagnostics
        // are shown alongside the signature outcome so a failure is never hidden
        // behind a verified data signature.
        var records = zoneRecords[zoneResult.zone] || [];
        if (records.length === 0 && zoneResult.record_validation) {
            records = [zoneResult.record_validation];
        }
        records.forEach(function(rv) {
            html += '<h4>Record Signature Verification' + (rv.name ? ' — ' + escapeHtml(rv.name) : '') + '</h4>';
            html += renderRecordValidation(rv);
        });

        // NSEC records
        if (zoneResult.nsec && zoneResult.nsec.length > 0) {
            html += '<h4>NSEC Records</h4>';
            zoneResult.nsec.forEach(function(nsec) {
                html += '<div class="record-card">';
                html += '<div class="record-header">';
                html += '<span class="record-type">NSEC</span>';
                html += '</div>';
                html += '<div class="record-data">' + escapeHtml(nsec.owner) + ' \u2192 ' + escapeHtml(nsec.next_domain) + '</div>';
                html += '<div class="record-meta">Types: ' + escapeHtml((nsec.type_bitmap || []).join(', ')) + '</div>';
                html += '</div>';
            });
        }

        // NSEC3 records
        if (zoneResult.nsec3 && zoneResult.nsec3.length > 0) {
            html += '<h4>NSEC3 Records</h4>';
            zoneResult.nsec3.forEach(function(nsec3) {
                var optOut = (nsec3.flags & 0x01) ? ' [opt-out]' : '';
                html += '<div class="record-card">';
                html += '<div class="record-header">';
                html += '<span class="record-type">NSEC3' + escapeHtml(optOut) + '</span>';
                html += '</div>';
                html += '<div class="record-data">' + escapeHtml(nsec3.hashed_owner) + ' \u2192 ' + escapeHtml(nsec3.next_hashed) + '</div>';
                html += '<div class="record-meta">Iterations: ' + nsec3.iterations + ' | Salt: ' + escapeHtml(nsec3.salt || '-') + ' | Types: ' + escapeHtml((nsec3.type_bitmap || []).join(', ')) + '</div>';
                html += '</div>';
            });
        }

        // Denial proof
        if (zoneResult.denial_proof) {
            var dp = zoneResult.denial_proof;
            html += '<h4>Denial of Existence</h4>';
            html += '<div class="record-card">';
            html += '<div class="record-header">';
            html += '<span class="record-type">' + escapeHtml(dp.proof_type) + '</span>';
            html += '<span class="record-tag">' + escapeHtml(dp.response_type || '') + '</span>';
            html += '</div>';
            html += '<div class="record-data">';
            if (dp.verified) {
                html += '<span class="ns-status secure">\u2713</span> ';
            } else if (dp.error) {
                html += '<span class="ns-status error">\u2717</span> ';
            }
            html += escapeHtml(dp.explanation || dp.error || '');
            html += '</div>';
            if (dp.covering_nsec) {
                html += '<div class="record-meta">Covering: ' + escapeHtml(dp.covering_nsec) + '</div>';
            }
            html += '</div>';
        }

        // Chain link
        if (zoneResult.chain_link) {
            html += '<h4>Chain of Trust</h4>';
            html += '<div class="record-card">';
            html += '<div class="record-data">';
            html += zoneResult.chain_link.ds_matches_ksk ?
                '<span class="ns-status secure">\u2713</span> DS matches DNSKEY' :
                '<span class="ns-status error">\u2717</span> DS does not match DNSKEY';
            html += '</div>';
            html += '<div class="record-meta">';
            html += 'Key Tag: ' + zoneResult.chain_link.key_tag;
            html += ' | Algorithm: ' + escapeHtml(zoneResult.chain_link.algorithm || 'N/A');
            html += '</div>';
            html += '</div>';
        }

        // Post-quantum paths: how the zone's DNSKEY RRset fares on each kind
        // of validator when the DS RRset names a post-quantum algorithm.
        if (zoneResult.post_quantum) {
            html += '<h4>Post-Quantum Paths</h4>';
            html += renderPostQuantum(zoneResult.post_quantum, 'the DNSKEY RRset');
        }

        // Server disagreements (RA6X-018): diagnostic, never a verdict change
        if (zoneResult.disagreements && zoneResult.disagreements.length > 0) {
            html += '<h4>Server Disagreements</h4>';
            zoneResult.disagreements.forEach(function(d) {
                html += '<div class="record-card" style="border-left: 3px solid var(--warning);">';
                html += '<div class="record-data">' + escapeHtml((d.server && d.server !== d.ip ? d.server + ' ' : '') + d.ip) + ': ' + escapeHtml(d.issue) + '</div>';
                html += '<div class="record-meta">Expected: ' + escapeHtml(d.expected || '') + ' | Got: ' + escapeHtml(d.got || '') + '</div>';
                html += '</div>';
            });
        }

        // Errors
        if (zoneResult.errors && zoneResult.errors.length > 0) {
            html += '<h4>Errors</h4>';
            zoneResult.errors.forEach(function(err) {
                html += '<div class="record-card" style="border-left: 3px solid var(--error);">';
                html += '<div class="record-data" style="color: var(--error);">' + escapeHtml(err) + '</div>';
                html += '</div>';
            });
        }

        // Warnings
        if (zoneResult.warnings && zoneResult.warnings.length > 0) {
            html += '<h4>Warnings</h4>';
            zoneResult.warnings.forEach(function(warn) {
                html += '<div class="record-card" style="border-left: 3px solid var(--warning);">';
                html += '<div class="record-data" style="color: var(--warning);">' + escapeHtml(warn) + '</div>';
                html += '</div>';
            });
        }

        zoneContentEl.innerHTML = html;
    }

    // Render one NSEC/NSEC3 proof (denial or wildcard) as a record card.
    function renderProof(title, proof) {
        var html = '<div class="record-card">';
        html += '<div class="record-header">';
        html += '<span class="record-type">' + escapeHtml(title) + ' (' + escapeHtml(proof.proof_type || '') + ')</span>';
        html += '<span class="record-tag">' + escapeHtml(proof.response_type || '') + '</span>';
        html += '</div>';
        html += '<div class="record-data">';
        if (proof.verified && proof.opt_out) {
            html += '<span class="ns-status warning">\u26A0</span> ';
        } else if (proof.verified) {
            html += '<span class="ns-status secure">\u2713</span> ';
        } else {
            html += '<span class="ns-status error">\u2717</span> ';
        }
        html += escapeHtml(proof.explanation || proof.error || '');
        html += '</div>';
        var meta = [];
        if (proof.covering_nsec) meta.push('Covering: ' + escapeHtml(proof.covering_nsec));
        if (proof.closest_encloser) meta.push('Closest encloser: ' + escapeHtml(proof.closest_encloser));
        if (proof.next_closer) meta.push('Next closer: ' + escapeHtml(proof.next_closer));
        if (proof.opt_out) meta.push('Opt-out: conclusion is insecure, not secure');
        if (proof.ignored && proof.ignored.length) meta.push('Ignored: ' + escapeHtml(proof.ignored.join('; ')));
        if (meta.length) {
            html += '<div class="record-meta">' + meta.join(' | ') + '</div>';
        }
        html += '</div>';
        return html;
    }

    // Render one per-name record validation with all of its diagnostics.
    function renderRecordValidation(rv) {
        var html = '<div class="record-card">';
        html += '<div class="record-data">';
        if (rv.rrsig_verified) {
            html += '<span class="ns-status secure">\u2713</span> ' + escapeHtml(rv.record_type) + ' RRSIG cryptographically verified (key tag ' + rv.signing_key_tag + ')';
        } else if (rv.error) {
            html += '<span class="ns-status error">\u2717</span> ' + escapeHtml(rv.error);
        } else {
            html += '<span class="ns-status warning">\u26A0</span> ' + escapeHtml(rv.record_type) + ' RRSIG not verified';
        }
        html += '</div>';
        var meta = ['Records found: ' + rv.record_count];
        if (rv.target) meta.push('Target: ' + escapeHtml(rv.target));
        if (rv.synthesized_from) meta.push('Synthesized from DNAME at: ' + escapeHtml(rv.synthesized_from));
        html += '<div class="record-meta">' + meta.join(' | ') + '</div>';
        html += '</div>';

        if (rv.wildcard) {
            html += '<div class="record-card">';
            html += '<div class="record-data">';
            html += (rv.wildcard_proof_verified ? '<span class="ns-status secure">\u2713</span> ' : '<span class="ns-status error">\u2717</span> ');
            html += 'Answer synthesized from wildcard ' + escapeHtml(rv.wildcard_source || '') + (rv.wildcard_proof_verified ? ' with a verified no-exact-match proof' : ' WITHOUT a verified no-exact-match proof');
            html += '</div>';
            html += '</div>';
            if (rv.wildcard_proof) {
                html += renderProof('Wildcard proof', rv.wildcard_proof);
            }
        }
        if (rv.denial_proof) {
            html += renderProof('Denial of existence', rv.denial_proof);
        }
        if (rv.post_quantum) {
            html += renderPostQuantum(rv.post_quantum, 'this answer');
        }
        if (rv.server_disagreements && rv.server_disagreements.length > 0) {
            rv.server_disagreements.forEach(function(d) {
                html += '<div class="record-card" style="border-left: 3px solid var(--warning);">';
                html += '<div class="record-data" style="color: var(--warning);">' + escapeHtml(d) + '</div>';
                html += '</div>';
            });
        }
        return html;
    }

    // Complete validation
    function completeValidation(data) {
        currentResult = data;
        hideStatus();

        // Reconcile every card and tab from the final payload: the zone events
        // streamed earlier may predate the leaf record validation, and alias
        // hops carry their own chains (RA6X-022).
        var chains = [data.chain || []];
        (data.cname_chains || []).forEach(function(c) { chains.push(c.chain || []); });
        chains.forEach(function(chain) {
            chain.forEach(function(zr) {
                if (!zr || !zr.zone) return;
                if (seenZones.has(zr.zone)) {
                    updateZoneCard(zr.zone, zr.status, zr);
                } else {
                    addZoneCard(zr.zone, zr.status, zr);
                }
            });
        });
        if (selectedZone && zoneResults[selectedZone]) {
            showZoneDetails(zoneResults[selectedZone]);
        }

        // Update badges
        var badgeHtml = '<span class="badge ' + data.result + '">' + data.result + '</span>';

        // Add CNAME chain indicator if present
        if (data.cname_chains && data.cname_chains.length > 0) {
            data.cname_chains.forEach(function(chain) {
                badgeHtml += '<span class="badge ' + chain.result + '">CNAME: ' + chain.result + '</span>';
            });
        }
        resultBadgesEl.innerHTML = badgeHtml;

        // Update timing
        durationValueEl.textContent = data.duration_ms + 'ms';

        // Count unique zones (seenZones tracks all zones added via SSE)
        zonesCountEl.textContent = seenZones.size;

        // Note: CNAME chain zones are already added via SSE events, don't re-add here

        // Update raw JSON
        rawJsonEl.textContent = JSON.stringify(data, null, 2);
    }

    // Helper functions

    function handleZoneTabKeydown(e) {
        var tabs = Array.prototype.slice.call(zoneTabsEl.querySelectorAll('.zone-tab'));
        var currentIndex = tabs.indexOf(e.currentTarget);
        if (currentIndex < 0) return;

        var nextIndex = -1;
        switch (e.key) {
            case 'ArrowRight':
                nextIndex = (currentIndex + 1) % tabs.length;
                break;
            case 'ArrowLeft':
                nextIndex = (currentIndex - 1 + tabs.length) % tabs.length;
                break;
            case 'Home':
                nextIndex = 0;
                break;
            case 'End':
                nextIndex = tabs.length - 1;
                break;
            default:
                return;
        }

        e.preventDefault();
        tabs[nextIndex].focus();
        tabs[nextIndex].click();
    }

    // Safe JSON parsing with error handling
    function safeJSONParse(str, fallback) {
        if (!str) return fallback || null;
        try {
            return JSON.parse(str);
        } catch (e) {
            console.error('JSON parse error:', e.message, 'Input:', str.substring(0, 100));
            return fallback || null;
        }
    }

    function getStatusIcon(status) {
        switch (status) {
            case 'secure': return '\u2713';
            case 'insecure': return '\u26A0';
            case 'bogus': return '\u2717';
            case 'indeterminate': return '?';
            case 'validating': return '\u2022';
            default: return '\u2022';
        }
    }

    function getStatusClass(status) {
        switch (status) {
            case 'secure': return 'secure';
            case 'insecure': return 'warning';
            case 'bogus': return 'error';
            case 'indeterminate': return 'warning';
            default: return '';
        }
    }

    function formatRTT(ns) {
        if (!ns) return '';
        const ms = ns / 1000000;
        if (ms < 1) {
            return (ns / 1000).toFixed(0) + '\u03bcs';
        }
        return ms.toFixed(0) + 'ms';
    }

    function formatDate(dateStr) {
        if (!dateStr) return 'N/A';
        try {
            var date = new Date(dateStr);
            return date.toLocaleDateString() + ' ' + date.toLocaleTimeString([], {hour: '2-digit', minute:'2-digit'});
        } catch (e) {
            return dateStr;
        }
    }

    function getTypeName(typeNum) {
        var types = {
            1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 15: 'MX', 16: 'TXT',
            28: 'AAAA', 43: 'DS', 46: 'RRSIG', 47: 'NSEC', 48: 'DNSKEY',
            50: 'NSEC3', 51: 'NSEC3PARAM', 257: 'CAA'
        };
        return types[typeNum] || ('TYPE' + typeNum);
    }

    // IANA mnemonics of the DNSSEC algorithm numbers (the server's
    // AlgorithmName table). A name here says nothing about support.
    function getAlgorithmName(alg) {
        var names = {
            1: 'RSAMD5', 3: 'DSA', 5: 'RSASHA1', 6: 'DSA-NSEC3-SHA1',
            7: 'RSASHA1-NSEC3-SHA1', 8: 'RSASHA256', 10: 'RSASHA512',
            12: 'ECC-GOST', 13: 'ECDSAP256SHA256', 14: 'ECDSAP384SHA384',
            15: 'ED25519', 16: 'ED448', 17: 'SM2SM3', 18: 'MLDSA44',
            19: 'MTLMLDSA44', 23: 'ECC-GOST12', 253: 'PRIVATEDNS',
            254: 'PRIVATEOID'
        };
        return names[alg] || '';
    }

    // "18 (MLDSA44)", or just the number when the registry has no name for it.
    function algorithmLabel(alg) {
        var name = getAlgorithmName(alg);
        return name ? alg + ' (' + name + ')' : String(alg);
    }

    // One line per algorithm family: which validators it stands for, and
    // whether subject (the DNSKEY RRset, or the answer) authenticates there.
    function renderPostQuantum(pq, subject) {
        function line(path, who) {
            var algs = (path.algorithms || []).join(', ');
            var out = '<div class="record-card">';
            out += '<div class="record-data">';
            out += path.valid ?
                '<span class="ns-status secure">\u2713</span> ' :
                '<span class="ns-status error">\u2717</span> ';
            out += escapeHtml(algs) + ': ' + escapeHtml(subject) + (path.valid ? ' authenticates' : ' does not authenticate');
            out += '</div>';
            out += '<div class="record-meta">' + escapeHtml(who) + (path.error ? ' | ' + escapeHtml(path.error) : '') + '</div>';
            out += '</div>';
            return out;
        }
        var html = line(pq.post_quantum, 'The path of validators that require the post-quantum algorithm');
        if (pq.classical) {
            html += line(pq.classical, 'The path of validators that do not implement the post-quantum algorithm');
        } else {
            html += '<div class="record-card"><div class="record-meta">The DS RRset names no classical algorithm: validators that do not implement the post-quantum algorithm treat the zone as unsigned.</div></div>';
        }
        return html;
    }

    function escapeHtml(str) {
        if (!str) return '';
        const div = document.createElement('div');
        div.textContent = str;
        return div.innerHTML;
    }

    // Check if a DNS DS record matches any RDAP DS record
    // Returns: true (match), false (no match), null (no RDAP data)
    function checkRDAPMatch(dnsDS, rdapSecureDNS) {
        if (!rdapSecureDNS || !rdapSecureDNS.ds_data || rdapSecureDNS.ds_data.length === 0) {
            return null;
        }

        var dnsDigest = (dnsDS.digest || '').toUpperCase();
        for (var i = 0; i < rdapSecureDNS.ds_data.length; i++) {
            var rdapDS = rdapSecureDNS.ds_data[i];
            var rdapDigest = (rdapDS.digest || '').toUpperCase();
            if (dnsDS.key_tag === rdapDS.key_tag &&
                dnsDS.algorithm === rdapDS.algorithm &&
                dnsDS.digest_type === rdapDS.digest_type &&
                dnsDigest === rdapDigest) {
                return true;
            }
        }
        return false;
    }

    // Get DS records that are only in RDAP (not in DNS)
    function getRDAPOnlyDS(dnsDS, rdapDS) {
        if (!rdapDS || rdapDS.length === 0) {
            return [];
        }
        if (!dnsDS || dnsDS.length === 0) {
            return rdapDS;
        }

        var dnsSet = {};
        dnsDS.forEach(function(ds) {
            var key = ds.key_tag + '-' + ds.algorithm + '-' + ds.digest_type + '-' + (ds.digest || '').toUpperCase();
            dnsSet[key] = true;
        });

        var onlyInRDAP = [];
        rdapDS.forEach(function(ds) {
            var key = ds.key_tag + '-' + ds.algorithm + '-' + ds.digest_type + '-' + (ds.digest || '').toUpperCase();
            if (!dnsSet[key]) {
                onlyInRDAP.push(ds);
            }
        });

        return onlyInRDAP;
    }

    // Add CNAME indicator to chain visualization
    function addCNAMEIndicator(source, target) {
        // Create CNAME indicator row
        var indicator = document.createElement('div');
        indicator.className = 'cname-indicator';
        indicator.setAttribute('aria-label', 'CNAME from ' + source + ' to ' + target);

        var html = '<span class="zone-indent" aria-hidden="true">' + getIndent(currentDepth) + '</span>';
        html += '<span class="cname-label">\u2192 CNAME</span>';
        html += '<span class="cname-target">' + escapeHtml(target) + '</span>';
        indicator.innerHTML = html;

        chainVisualizationEl.appendChild(indicator);

        // Reset depth for CNAME chain (starts fresh from root)
        currentDepth = 0;
        inCnameChain = true;
    }

    // Initialize collapsible sections with localStorage persistence
    function initCollapsibleSections() {
        var sections = [
            { id: 'about-section', key: 'aboutSectionCollapsed' },
            { id: 'api-section', key: 'apiSectionCollapsed' }
        ];

        sections.forEach(function(section) {
            var el = document.getElementById(section.id);
            if (el) {
                // Restore state from localStorage
                var collapsed = localStorage.getItem(section.key);
                if (collapsed === 'true') {
                    el.removeAttribute('open');
                }

                // Save state on toggle
                el.addEventListener('toggle', function() {
                    localStorage.setItem(section.key, !el.open);
                });
            }
        });
    }

    // Initialize on DOM ready
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function() {
            init();
            initCollapsibleSections();
        });
    } else {
        init();
        initCollapsibleSections();
    }
})();
