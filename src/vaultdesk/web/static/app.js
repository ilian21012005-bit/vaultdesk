"use strict";

(() => {
  const THEME_STORAGE_KEY = "vaultdesk-theme";
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";

  const state = {
    activeTab: "documents",
    query: "",
    activeTag: "",
    selectedDocId: null,
    selectedDocFilename: "",
    previewRequestSeq: 0,
    docsRequestSeq: 0,
    includeDoneDeadlines: false,
    searchTimer: null,
    pendingUploadFile: null,
    dragDepth: 0,
    theme: "dark",
  };

  const els = {
    statusPill: document.getElementById("vault-status-pill"),
    btnTheme: document.getElementById("btn-theme"),
    btnShortcuts: document.getElementById("btn-shortcuts"),
    btnVerify: document.getElementById("btn-verify"),
    btnExportCsv: document.getElementById("btn-export-csv"),
    btnExportBackup: document.getElementById("btn-export-backup"),
    btnExportIcs: document.getElementById("btn-export-ics"),
    btnLock: document.getElementById("btn-lock"),
    kpiDocuments: document.getElementById("kpi-documents"),
    kpiGeneration: document.getElementById("kpi-generation"),
    kpiDeadlines: document.getElementById("kpi-deadlines"),
    kpiOverdue: document.getElementById("kpi-overdue"),
    kpiBalance: document.getElementById("kpi-balance"),
    kpiCurrencies: document.getElementById("kpi-currencies"),
    tabButtons: Array.from(document.querySelectorAll(".tab-btn")),
    tabPanels: {
      documents: document.getElementById("panel-documents"),
      deadlines: document.getElementById("panel-deadlines"),
      ledger: document.getElementById("panel-ledger"),
    },
    searchInput: document.getElementById("search-input"),
    btnClearSearch: document.getElementById("btn-clear-search"),
    tagChips: document.getElementById("tag-chips"),
    uploadForm: document.getElementById("upload-form"),
    uploadDropzone: document.getElementById("upload-dropzone"),
    uploadFile: document.getElementById("upload-file"),
    uploadFileLabel: document.getElementById("upload-file-label"),
    uploadFileMeta: document.getElementById("upload-file-meta"),
    uploadTags: document.getElementById("upload-tags"),
    btnUpload: document.getElementById("btn-upload"),
    documentsState: document.getElementById("documents-state"),
    documentsList: document.getElementById("documents-list"),
    previewPanel: document.getElementById("doc-preview-panel"),
    previewTitle: document.getElementById("preview-title"),
    btnClosePreview: document.getElementById("btn-close-preview"),
    previewEmpty: document.getElementById("preview-empty"),
    previewContent: document.getElementById("preview-content"),
    previewMeta: document.getElementById("preview-meta"),
    previewEditForm: document.getElementById("preview-edit-form"),
    previewEditTitle: document.getElementById("preview-edit-title"),
    previewEditTags: document.getElementById("preview-edit-tags"),
    btnPreviewSave: document.getElementById("btn-preview-save"),
    previewDownload: document.getElementById("preview-download"),
    previewDelete: document.getElementById("preview-delete"),
    previewDeadlines: document.getElementById("preview-deadlines"),
    previewText: document.getElementById("preview-text"),
    toggleDoneDeadlines: document.getElementById("toggle-done-deadlines"),
    deadlinesState: document.getElementById("deadlines-state"),
    deadlinesList: document.getElementById("deadlines-list"),
    ledgerTotalsBar: document.getElementById("ledger-totals-bar"),
    ledgerCurrencyTotals: document.getElementById("ledger-currency-totals"),
    ledgerCategoriesList: document.getElementById("ledger-categories-list"),
    ledgerForm: document.getElementById("ledger-form"),
    ledgerDate: document.getElementById("ledger-date"),
    ledgerPayee: document.getElementById("ledger-payee"),
    ledgerAmount: document.getElementById("ledger-amount"),
    ledgerCurrency: document.getElementById("ledger-currency"),
    ledgerCategory: document.getElementById("ledger-category"),
    ledgerMemo: document.getElementById("ledger-memo"),
    btnLedgerSubmit: document.getElementById("btn-ledger-submit"),
    ledgerState: document.getElementById("ledger-state"),
    ledgerTbody: document.getElementById("ledger-tbody"),
    confirmDialog: document.getElementById("confirm-dialog"),
    confirmDialogTitle: document.getElementById("confirm-dialog-title"),
    confirmDialogMessage: document.getElementById("confirm-dialog-message"),
    confirmDialogCancel: document.getElementById("confirm-dialog-cancel"),
    confirmDialogConfirm: document.getElementById("confirm-dialog-confirm"),
    shortcutsDialog: document.getElementById("shortcuts-dialog"),
    shortcutsDialogClose: document.getElementById("shortcuts-dialog-close"),
    toastRegion: document.getElementById("toast-region"),
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function showToast(message, kind = "ok") {
    const toast = el("div", `toast toast-${kind}`, message);
    els.toastRegion.appendChild(toast);
    window.setTimeout(() => {
      toast.remove();
    }, 4200);
  }

  function setStatusPill(text, variant) {
    els.statusPill.textContent = text;
    els.statusPill.className = `status-pill status-${variant}`;
  }

  function setBanner(node, message, isError = false) {
    if (!message) {
      node.hidden = true;
      node.textContent = "";
      node.classList.remove("is-error");
      return;
    }
    node.hidden = false;
    node.textContent = message;
    node.classList.toggle("is-error", isError);
  }

  function formatBytes(size) {
    if (size < 1024) {
      return `${size} o`;
    }
    if (size < 1024 * 1024) {
      return `${(size / 1024).toFixed(1)} Kio`;
    }
    return `${(size / (1024 * 1024)).toFixed(2)} Mio`;
  }

  function urgencyLabel(urgency, status) {
    if (status === "done") {
      return "Terminée";
    }
    if (urgency === "overdue") {
      return "En retard";
    }
    if (urgency === "due_soon") {
      return "Imminente";
    }
    return "À venir";
  }

  function readStoredTheme() {
    try {
      const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === "light" || saved === "dark") {
        return saved;
      }
    } catch {
      // Ignore storage access errors in restricted modes
    }
    return "dark";
  }

  function applyTheme(theme, persist = false) {
    const normalized = theme === "light" ? "light" : "dark";
    state.theme = normalized;
    document.documentElement.dataset.theme = normalized;
    if (els.btnTheme) {
      const isLight = normalized === "light";
      els.btnTheme.setAttribute("aria-pressed", isLight ? "true" : "false");
      els.btnTheme.textContent = isLight ? "Thème sombre" : "Thème clair";
    }
    if (persist) {
      try {
        window.localStorage.setItem(THEME_STORAGE_KEY, normalized);
      } catch {
        // Ignore storage write errors
      }
    }
  }

  function updateSelectedFilePreview(file) {
    if (!file) {
      state.pendingUploadFile = null;
      els.uploadDropzone.classList.remove("has-file");
      els.uploadFileLabel.textContent = "Choisir un fichier ou glisser-déposer";
      els.uploadFileMeta.textContent = "";
      els.uploadFileMeta.hidden = true;
      return;
    }
    state.pendingUploadFile = file;
    els.uploadDropzone.classList.add("has-file");
    els.uploadFileLabel.textContent = file.name;
    const ext = file.name.includes(".") ? file.name.split(".").pop().toUpperCase() : "BIN";
    els.uploadFileMeta.textContent = `${ext} · ${formatBytes(file.size)}`;
    els.uploadFileMeta.hidden = false;
  }

  function openConfirmDialog({ title, message, confirmLabel }) {
    const dialog = els.confirmDialog;
    if (!dialog || typeof dialog.showModal !== "function" || dialog.open) {
      return Promise.resolve(false);
    }

    const previousFocus = document.activeElement;
    els.confirmDialogTitle.textContent = title;
    els.confirmDialogMessage.textContent = message;
    els.confirmDialogConfirm.textContent = confirmLabel || "Confirmer";

    return new Promise((resolve) => {
      let settled = false;

      function finish(result) {
        if (settled) {
          return;
        }
        settled = true;
        els.confirmDialogConfirm.removeEventListener("click", onConfirm);
        els.confirmDialogCancel.removeEventListener("click", onCancel);
        dialog.removeEventListener("cancel", onDialogCancel);
        dialog.removeEventListener("close", onDialogClose);
        dialog.removeEventListener("click", onBackdropClick);
        if (dialog.open) {
          dialog.close();
        }
        if (previousFocus && previousFocus.isConnected && typeof previousFocus.focus === "function") {
          previousFocus.focus();
        }
        resolve(result);
      }

      function onConfirm() {
        finish(true);
      }

      function onCancel() {
        finish(false);
      }

      function onDialogCancel(event) {
        event.preventDefault();
        finish(false);
      }

      function onDialogClose() {
        finish(false);
      }

      function onBackdropClick(event) {
        if (event.target === dialog) {
          finish(false);
        }
      }

      els.confirmDialogConfirm.addEventListener("click", onConfirm);
      els.confirmDialogCancel.addEventListener("click", onCancel);
      dialog.addEventListener("cancel", onDialogCancel);
      dialog.addEventListener("close", onDialogClose);
      dialog.addEventListener("click", onBackdropClick);
      dialog.showModal();
      els.confirmDialogCancel.focus();
    });
  }

  async function apiFetch(url, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = new Headers(options.headers || {});
    if (method !== "GET" && method !== "HEAD") {
      headers.set("X-CSRF-Token", csrfToken);
    }

    const response = await window.fetch(url, {
      ...options,
      method,
      headers,
      credentials: "same-origin",
    });

    const contentType = response.headers.get("content-type") || "";
    let data = null;
    if (contentType.includes("application/json")) {
      data = await response.json();
    }

    if (!response.ok) {
      const msg = (data && data.error) || `Erreur HTTP ${response.status}`;
      const error = new Error(msg);
      error.status = response.status;
      throw error;
    }

    return data;
  }

  async function loadOverview() {
    try {
      const data = await apiFetch("/api/overview");
      els.kpiDocuments.textContent = String(data.documents_count);
      els.kpiGeneration.textContent = `Génération #${data.generation}`;
      els.kpiDeadlines.textContent = String(data.open_deadlines_count);
      els.kpiOverdue.textContent =
        data.overdue_count > 0
          ? `${data.overdue_count} en retard · ${data.due_soon_count} imminentes`
          : `${data.due_soon_count} imminentes · aucun retard`;

      const totalsEntries = Object.entries(data.ledger_totals || {});
      if (totalsEntries.length === 0) {
        els.kpiBalance.textContent = "0.00 EUR";
        els.kpiCurrencies.textContent = "Aucune écriture";
      } else {
        els.kpiBalance.textContent = totalsEntries[0][1].formatted;
        els.kpiCurrencies.textContent =
          totalsEntries.length > 1
            ? totalsEntries.map(([, val]) => val.formatted).join(" · ")
            : `Devise ${totalsEntries[0][0]}`;
      }

      renderTagChips(data.tags || []);
      setStatusPill(`Coffre scellé · gén. ${data.generation}`, "ok");
    } catch (err) {
      setStatusPill("Erreur de connexion", "error");
      showToast(err.message, "error");
    }
  }

  function renderTagChips(tags) {
    const clearedStaleTag = Boolean(state.activeTag && !tags.includes(state.activeTag));
    if (clearedStaleTag) {
      state.activeTag = "";
    }

    const nodes = [];
    const allChip = el("button", `chip${state.activeTag === "" ? " is-active" : ""}`, "Tous");
    allChip.type = "button";
    allChip.addEventListener("click", () => {
      state.activeTag = "";
      loadDocuments();
      renderTagChips(tags);
    });
    nodes.push(allChip);

    for (const tag of tags) {
      const btn = el("button", `chip${state.activeTag === tag ? " is-active" : ""}`, `#${tag}`);
      btn.type = "button";
      btn.addEventListener("click", () => {
        state.activeTag = state.activeTag === tag ? "" : tag;
        loadDocuments();
        renderTagChips(tags);
      });
      nodes.push(btn);
    }

    els.tagChips.replaceChildren(...nodes);
    if (clearedStaleTag) {
      loadDocuments();
    }
  }

  async function loadDocuments() {
    const seq = ++state.docsRequestSeq;
    setBanner(els.documentsState, "Chargement des documents…");
    const params = new URLSearchParams();
    if (state.query) {
      params.set("q", state.query);
    }
    if (state.activeTag) {
      params.set("tag", state.activeTag);
    }

    const qs = params.toString();
    const url = qs ? `/api/documents?${qs}` : "/api/documents";

    try {
      const data = await apiFetch(url);
      if (seq !== state.docsRequestSeq) {
        return;
      }
      setBanner(els.documentsState, "");
      renderDocumentList(data.documents || []);
    } catch (err) {
      if (seq !== state.docsRequestSeq) {
        return;
      }
      setBanner(els.documentsState, err.message, true);
      els.documentsList.replaceChildren();
    }
  }

  function renderDocumentList(docs) {
    if (docs.length === 0) {
      const empty = el(
        "div",
        "empty-state",
        state.query || state.activeTag
          ? "Aucun document ne correspond à ce filtre."
          : "Votre coffre est vide. Importez votre premier PDF, note Markdown ou relevé bancaire.",
      );
      els.documentsList.replaceChildren(empty);
      return;
    }

    const fragment = document.createDocumentFragment();
    for (const doc of docs) {
      const card = el(
        "button",
        `doc-item${state.selectedDocId === doc.id ? " is-selected" : ""}`,
      );
      card.type = "button";
      card.dataset.docId = String(doc.id);

      const top = el("div", "doc-item-top");
      const title = el("span", "doc-title", doc.filename);
      top.appendChild(title);
      if (doc.amount_formatted) {
        top.appendChild(el("span", "doc-amount", doc.amount_formatted));
      }
      card.appendChild(top);

      const meta = el("div", "doc-meta-line");
      meta.appendChild(el("span", "", doc.mime_type));
      meta.appendChild(el("span", "", "·"));
      meta.appendChild(el("span", "", formatBytes(doc.size_bytes)));
      meta.appendChild(el("span", "", "·"));
      meta.appendChild(el("span", "", doc.created_at.slice(0, 10)));
      card.appendChild(meta);

      if (doc.tags && doc.tags.length > 0) {
        const tagRow = el("div", "chip-row");
        for (const tag of doc.tags) {
          tagRow.appendChild(el("span", "badge", `#${tag}`));
        }
        card.appendChild(tagRow);
      }

      if (doc.snippet) {
        card.appendChild(el("div", "doc-snippet", doc.snippet));
      }

      card.addEventListener("click", () => {
        openDocumentPreview(doc.id);
      });
      fragment.appendChild(card);
    }

    els.documentsList.replaceChildren(fragment);
  }

  async function openDocumentPreview(docId) {
    const seq = ++state.previewRequestSeq;
    try {
      const doc = await apiFetch(`/api/documents/${docId}`);
      if (seq !== state.previewRequestSeq) {
        return;
      }
      state.selectedDocId = docId;
      for (const item of els.documentsList.querySelectorAll(".doc-item")) {
        item.classList.toggle("is-selected", item.dataset.docId === String(docId));
      }
      state.selectedDocFilename = doc.filename;
      els.previewTitle.textContent = doc.filename;
      els.btnClosePreview.hidden = false;
      els.previewEmpty.hidden = true;
      els.previewContent.hidden = false;

      const metaItems = [
        ["Type MIME", doc.mime_type],
        ["Taille", formatBytes(doc.size_bytes)],
        ["Montant détecté", doc.amount_formatted || "—"],
        ["Empreinte SHA-256", `${doc.sha256.slice(0, 16)}…`],
      ];
      const metaNodes = [];
      for (const [label, value] of metaItems) {
        const wrapper = el("div");
        wrapper.appendChild(el("dt", "", label));
        wrapper.appendChild(el("dd", "", value));
        metaNodes.push(wrapper);
      }
      els.previewMeta.replaceChildren(...metaNodes);

      if (els.previewEditTitle) {
        els.previewEditTitle.value = doc.filename || "";
      }
      if (els.previewEditTags) {
        els.previewEditTags.value = (doc.tags || []).join(", ");
      }
      els.previewDownload.setAttribute("href", `/api/documents/${doc.id}/download`);
      els.previewDelete.dataset.docId = String(doc.id);
      els.previewDelete.dataset.docFilename = doc.filename;

      const dlNodes = [];
      if (!doc.deadlines || doc.deadlines.length === 0) {
        dlNodes.push(el("li", "muted", "Aucune échéance détectée."));
      } else {
        for (const dl of doc.deadlines) {
          const li = el("li");
          li.appendChild(el("span", "tabular", `${dl.due_date} · ${dl.label}`));
          const badgeClass =
            dl.status === "done" ? "badge badge-done" : `badge badge-${dl.urgency}`;
          li.appendChild(el("span", badgeClass, urgencyLabel(dl.urgency, dl.status)));
          dlNodes.push(li);
        }
      }
      els.previewDeadlines.replaceChildren(...dlNodes);

      els.previewText.textContent = doc.extracted_text || "(Aucun texte extrait)";
    } catch (err) {
      if (seq !== state.previewRequestSeq) {
        return;
      }
      closeDocumentPreview();
      showToast(err.message, "error");
    }
  }

  function closeDocumentPreview() {
    state.previewRequestSeq += 1;
    const prevDocId = state.selectedDocId;
    const activeEl = document.activeElement;
    if (els.previewPanel && activeEl && els.previewPanel.contains(activeEl)) {
      let targetFocus = null;
      if (prevDocId !== null) {
        for (const item of els.documentsList.querySelectorAll(".doc-item")) {
          if (item.dataset.docId === String(prevDocId)) {
            targetFocus = item;
            break;
          }
        }
      }
      if (targetFocus && targetFocus.isConnected && typeof targetFocus.focus === "function") {
        targetFocus.focus();
      } else if (els.searchInput && typeof els.searchInput.focus === "function") {
        els.searchInput.focus();
      }
    }

    state.selectedDocId = null;
    state.selectedDocFilename = "";
    els.previewTitle.textContent = "Aperçu du document";
    els.btnClosePreview.hidden = true;
    els.previewContent.hidden = true;
    els.previewEmpty.hidden = false;
    els.previewText.textContent = "";
    els.previewMeta.replaceChildren();
    els.previewDeadlines.replaceChildren();
    els.previewDownload.setAttribute("href", "#");
    delete els.previewDelete.dataset.docId;
    delete els.previewDelete.dataset.docFilename;
    if (els.previewEditTitle) {
      els.previewEditTitle.value = "";
    }
    if (els.previewEditTags) {
      els.previewEditTags.value = "";
    }
    for (const item of els.documentsList.querySelectorAll(".doc-item")) {
      item.classList.remove("is-selected");
    }
  }

  async function loadDeadlines() {
    setBanner(els.deadlinesState, "Chargement des échéances…");
    const include = state.includeDoneDeadlines ? "1" : "0";
    try {
      const data = await apiFetch(`/api/deadlines?include_done=${include}`);
      setBanner(els.deadlinesState, "");
      renderDeadlines(data.deadlines || []);
    } catch (err) {
      setBanner(els.deadlinesState, err.message, true);
      els.deadlinesList.replaceChildren();
    }
  }

  function renderDeadlines(deadlines) {
    if (deadlines.length === 0) {
      els.deadlinesList.replaceChildren(
        el("div", "empty-state", "Aucune échéance à afficher pour le moment."),
      );
      return;
    }

    const fragment = document.createDocumentFragment();
    for (const dl of deadlines) {
      const card = el("article", "card deadline-card");
      const info = el("div", "deadline-info");

      const title = el("div", "deadline-title");
      const badgeClass =
        dl.status === "done" ? "badge badge-done" : `badge badge-${dl.urgency}`;
      title.appendChild(el("span", badgeClass, urgencyLabel(dl.urgency, dl.status)));
      title.appendChild(el("span", "", `${dl.due_date} — ${dl.label}`));
      info.appendChild(title);

      if (dl.source_excerpt) {
        info.appendChild(el("span", "muted small", dl.source_excerpt));
      }
      card.appendChild(info);

      if (dl.status !== "done") {
        const doneBtn = el("button", "btn btn-secondary btn-sm", "Marquer terminée");
        doneBtn.type = "button";
        doneBtn.addEventListener("click", async () => {
          doneBtn.disabled = true;
          try {
            await apiFetch(`/api/deadlines/${dl.id}/done`, { method: "POST" });
            showToast("Échéance marquée comme terminée.");
            await Promise.all([loadDeadlines(), loadOverview()]);
          } catch (err) {
            doneBtn.disabled = false;
            showToast(err.message, "error");
          }
        });
        card.appendChild(doneBtn);
      }

      fragment.appendChild(card);
    }

    els.deadlinesList.replaceChildren(fragment);
  }

  async function loadLedger() {
    setBanner(els.ledgerState, "Chargement du journal financier…");
    try {
      const [ledgerData, summaryData] = await Promise.all([
        apiFetch("/api/ledger"),
        apiFetch("/api/ledger/summary"),
      ]);
      setBanner(els.ledgerState, "");
      renderLedger(ledgerData.entries || [], summaryData.totals || ledgerData.totals || {});
      renderCategoryBreakdown(
        summaryData.categories || ledgerData.categories || [],
        summaryData.currency_totals || ledgerData.currency_totals || {},
      );
    } catch (err) {
      setBanner(els.ledgerState, err.message, true);
      els.ledgerTbody.replaceChildren();
      els.ledgerCategoriesList.replaceChildren();
    }
  }

  function renderCategoryBreakdown(categories, currencyTotals) {
    const summaryBadges = [];
    for (const [ccy, totals] of Object.entries(currencyTotals)) {
      summaryBadges.push(
        el("span", "badge badge-upcoming", `${ccy} Revenus: +${totals.income_formatted}`),
      );
      summaryBadges.push(
        el("span", "badge badge-overdue", `${ccy} Dépenses: -${totals.expenses_formatted}`),
      );
      summaryBadges.push(el("span", "badge", `${ccy} Net: ${totals.net_formatted}`));
    }
    els.ledgerCurrencyTotals.replaceChildren(...summaryBadges);

    if (categories.length === 0) {
      els.ledgerCategoriesList.replaceChildren(
        el("div", "empty-state", "Aucune écriture pour calculer la répartition par catégorie."),
      );
      return;
    }

    const grouped = new Map();
    for (const item of categories) {
      const list = grouped.get(item.currency) || [];
      list.push(item);
      grouped.set(item.currency, list);
    }

    const fragment = document.createDocumentFragment();
    for (const [ccy, items] of grouped.entries()) {
      const ccyStats = currencyTotals[ccy] || { income_cents: 0, expenses_cents: 0 };
      const totalExp = Number(ccyStats.expenses_cents) || 0;
      const totalInc = Number(ccyStats.income_cents) || 0;

      const group = el("div", "breakdown-group");
      group.appendChild(el("div", "breakdown-group-title", `Devise ${ccy}`));

      for (const item of items) {
        const row = el("div", "breakdown-row");
        const head = el("div", "breakdown-row-head");
        const catLabel = el(
          "span",
          "breakdown-cat-name",
          `${item.category} (${item.entry_count})`,
        );
        const netBadge = el("span", "badge", `Net : ${item.net_formatted}`);
        head.appendChild(catLabel);
        head.appendChild(netBadge);
        row.appendChild(head);

        const metrics = el("div", "breakdown-metrics");
        if (item.expenses_cents > 0) {
          const pct = totalExp > 0 ? Math.round((item.expenses_cents * 100) / totalExp) : 0;
          const line = el("div", "breakdown-bar-line");
          line.appendChild(el("span", "breakdown-kind", "Dépenses"));
          const prog = el("progress", "category-progress is-expense");
          prog.max = 100;
          prog.value = pct;
          prog.setAttribute("aria-label", `Dépenses ${item.category} (${ccy})`);
          line.appendChild(prog);
          line.appendChild(
            el("span", "breakdown-values amount-neg", `-${item.expenses_formatted} (${pct}%)`),
          );
          metrics.appendChild(line);
        }
        if (item.income_cents > 0) {
          const pct = totalInc > 0 ? Math.round((item.income_cents * 100) / totalInc) : 0;
          const line = el("div", "breakdown-bar-line");
          line.appendChild(el("span", "breakdown-kind", "Revenus"));
          const prog = el("progress", "category-progress is-income");
          prog.max = 100;
          prog.value = pct;
          prog.setAttribute("aria-label", `Revenus ${item.category} (${ccy})`);
          line.appendChild(prog);
          line.appendChild(
            el("span", "breakdown-values amount-pos", `+${item.income_formatted} (${pct}%)`),
          );
          metrics.appendChild(line);
        }
        row.appendChild(metrics);
        group.appendChild(row);
      }

      fragment.appendChild(group);
    }

    els.ledgerCategoriesList.replaceChildren(fragment);
  }

  function renderLedger(entries, totals) {
    const totalBadges = Object.entries(totals).map(([ccy, val]) =>
      el("span", "badge", `${ccy}: ${val.formatted}`),
    );
    els.ledgerTotalsBar.replaceChildren(...totalBadges);

    if (entries.length === 0) {
      const tr = el("tr");
      const td = el("td", "muted", "Aucune écriture comptable enregistrée.");
      td.colSpan = 5;
      tr.appendChild(td);
      els.ledgerTbody.replaceChildren(tr);
      return;
    }

    const fragment = document.createDocumentFragment();
    for (const entry of entries) {
      const tr = el("tr");
      tr.appendChild(el("td", "", entry.entry_date));
      tr.appendChild(el("td", "", entry.payee));
      tr.appendChild(el("td", "", entry.category));
      tr.appendChild(el("td", "muted", entry.memo || "—"));
      const amountClass =
        entry.amount_cents < 0 ? "num-col amount-neg" : "num-col amount-pos";
      tr.appendChild(el("td", amountClass, entry.amount_formatted));
      fragment.appendChild(tr);
    }
    els.ledgerTbody.replaceChildren(fragment);
  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    for (const btn of els.tabButtons) {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    }
    for (const [name, panel] of Object.entries(els.tabPanels)) {
      panel.hidden = name !== tabName;
    }
    if (tabName === "deadlines") {
      loadDeadlines();
    } else if (tabName === "ledger") {
      loadLedger();
    }
  }

  function bindDropzoneEvents() {
    const dz = els.uploadDropzone;
    if (!dz) {
      return;
    }

    dz.addEventListener("dragenter", (event) => {
      event.preventDefault();
      state.dragDepth += 1;
      dz.classList.add("is-dragover");
    });

    dz.addEventListener("dragover", (event) => {
      event.preventDefault();
      if (event.dataTransfer) {
        event.dataTransfer.dropEffect = "copy";
      }
      dz.classList.add("is-dragover");
    });

    dz.addEventListener("dragleave", () => {
      state.dragDepth = Math.max(0, state.dragDepth - 1);
      if (state.dragDepth === 0) {
        dz.classList.remove("is-dragover");
      }
    });

    dz.addEventListener("drop", (event) => {
      event.preventDefault();
      state.dragDepth = 0;
      dz.classList.remove("is-dragover");
      const files = event.dataTransfer && event.dataTransfer.files;
      if (!files || files.length === 0) {
        return;
      }
      const droppedFile = files[0];
      try {
        const dt = new DataTransfer();
        dt.items.add(droppedFile);
        els.uploadFile.files = dt.files;
      } catch {
        // Fallback relies on state.pendingUploadFile
      }
      updateSelectedFilePreview(droppedFile);
      showToast(`Fichier prêt à chiffrer : ${droppedFile.name}`);
    });
  }

  function bindEvents() {
    els.btnTheme.addEventListener("click", () => {
      const nextTheme = state.theme === "dark" ? "light" : "dark";
      applyTheme(nextTheme, true);
    });

    els.btnLock.addEventListener("click", async () => {
      els.btnLock.disabled = true;
      try {
        await apiFetch("/api/session/lock", { method: "POST" });
        window.location.replace("/");
      } catch (err) {
        els.btnLock.disabled = false;
        showToast(err.message, "error");
      }
    });

    els.tabButtons.forEach((btn, idx) => {
      btn.addEventListener("click", () => {
        switchTab(btn.dataset.tab);
      });
      btn.addEventListener("keydown", (event) => {
        let nextIdx = -1;
        if (event.key === "ArrowRight") {
          nextIdx = (idx + 1) % els.tabButtons.length;
        } else if (event.key === "ArrowLeft") {
          nextIdx = (idx - 1 + els.tabButtons.length) % els.tabButtons.length;
        } else if (event.key === "Home") {
          nextIdx = 0;
        } else if (event.key === "End") {
          nextIdx = els.tabButtons.length - 1;
        }
        if (nextIdx >= 0) {
          event.preventDefault();
          const targetBtn = els.tabButtons[nextIdx];
          switchTab(targetBtn.dataset.tab);
          targetBtn.focus();
        }
      });
    });

    els.searchInput.addEventListener("input", () => {
      state.query = els.searchInput.value.trim();
      els.btnClearSearch.hidden = state.query.length === 0;
      window.clearTimeout(state.searchTimer);
      state.searchTimer = window.setTimeout(() => {
        loadDocuments();
      }, 180);
    });

    els.btnClearSearch.addEventListener("click", () => {
      els.searchInput.value = "";
      state.query = "";
      els.btnClearSearch.hidden = true;
      loadDocuments();
      els.searchInput.focus();
    });

    let shortcutsReturnFocus = null;

    function openShortcutsDialog() {
      const dialog = els.shortcutsDialog;
      if (!dialog || typeof dialog.showModal !== "function" || dialog.open) {
        return;
      }
      if (els.confirmDialog && els.confirmDialog.open) {
        return;
      }
      shortcutsReturnFocus = document.activeElement;
      dialog.showModal();
      if (els.shortcutsDialogClose) {
        els.shortcutsDialogClose.focus();
      }
    }

    function closeShortcutsDialog() {
      const dialog = els.shortcutsDialog;
      if (!dialog) {
        return;
      }
      if (dialog.open) {
        dialog.close();
      }
      if (
        shortcutsReturnFocus &&
        shortcutsReturnFocus.isConnected &&
        typeof shortcutsReturnFocus.focus === "function"
      ) {
        shortcutsReturnFocus.focus();
      }
      shortcutsReturnFocus = null;
    }

    if (els.btnShortcuts) {
      els.btnShortcuts.addEventListener("click", openShortcutsDialog);
    }
    if (els.shortcutsDialogClose) {
      els.shortcutsDialogClose.addEventListener("click", closeShortcutsDialog);
    }
    if (els.shortcutsDialog) {
      els.shortcutsDialog.addEventListener("cancel", (event) => {
        event.preventDefault();
        closeShortcutsDialog();
      });
      els.shortcutsDialog.addEventListener("click", (event) => {
        if (event.target === els.shortcutsDialog) {
          closeShortcutsDialog();
        }
      });
    }

    document.addEventListener("keydown", (event) => {
      if (event.ctrlKey || event.metaKey || event.altKey) {
        return;
      }
      const confirmOpen = Boolean(els.confirmDialog && els.confirmDialog.open);
      const shortcutsOpen = Boolean(els.shortcutsDialog && els.shortcutsDialog.open);

      if (event.key === "Escape") {
        if (!confirmOpen && !shortcutsOpen && state.selectedDocId !== null) {
          closeDocumentPreview();
        }
        return;
      }

      if (confirmOpen || shortcutsOpen) {
        return;
      }

      const active = document.activeElement;
      const tag = active ? active.tagName : "";
      if (
        tag === "INPUT" ||
        tag === "TEXTAREA" ||
        tag === "SELECT" ||
        (active && active.isContentEditable)
      ) {
        return;
      }

      if (event.key === "/") {
        event.preventDefault();
        switchTab("documents");
        els.searchInput.focus();
      } else if (event.key === "?") {
        event.preventDefault();
        openShortcutsDialog();
      }
    });

    els.uploadFile.addEventListener("change", () => {
      const file = els.uploadFile.files && els.uploadFile.files[0];
      updateSelectedFilePreview(file || null);
    });

    bindDropzoneEvents();

    els.uploadForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const file =
        (els.uploadFile.files && els.uploadFile.files[0]) || state.pendingUploadFile;
      if (!file) {
        showToast("Sélectionnez un fichier à importer.", "error");
        return;
      }

      const formData = new FormData();
      formData.append("file", file);
      formData.append("tags", els.uploadTags.value.trim());

      els.btnUpload.disabled = true;
      try {
        const res = await apiFetch("/api/documents/upload", {
          method: "POST",
          body: formData,
        });
        showToast(`Document chiffré et importé : ${res.document.filename}`);
        els.uploadForm.reset();
        updateSelectedFilePreview(null);
        await Promise.all([loadOverview(), loadDocuments()]);
        await openDocumentPreview(res.document.id);
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        els.btnUpload.disabled = false;
      }
    });

    els.btnClosePreview.addEventListener("click", closeDocumentPreview);

    if (els.previewEditForm) {
      els.previewEditForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        const docId = state.selectedDocId;
        if (!docId) {
          return;
        }
        const title = els.previewEditTitle.value.trim();
        const tags = els.previewEditTags.value
          .split(",")
          .map((t) => t.trim())
          .filter(Boolean);

        els.btnPreviewSave.disabled = true;
        try {
          await apiFetch(`/api/documents/${docId}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ title, tags }),
          });
          showToast("Métadonnées du document enregistrées.");
          const tasks = [loadOverview(), loadDocuments()];
          if (state.selectedDocId === docId) {
            tasks.push(openDocumentPreview(docId));
          }
          await Promise.all(tasks);
        } catch (err) {
          showToast(err.message, "error");
        } finally {
          els.btnPreviewSave.disabled = false;
        }
      });
    }

    els.previewDelete.addEventListener("click", async () => {
      const docId = Number(els.previewDelete.dataset.docId);
      const docName =
        els.previewDelete.dataset.docFilename || state.selectedDocFilename || `#${docId}`;
      if (!docId) {
        return;
      }

      const confirmed = await openConfirmDialog({
        title: "Supprimer le document ?",
        message: `Supprimer définitivement « ${docName} » et ses échéances associées du coffre ? Cette action est irréversible.`,
        confirmLabel: "Supprimer définitivement",
      });
      if (!confirmed) {
        return;
      }

      els.previewDelete.disabled = true;
      try {
        await apiFetch(`/api/documents/${docId}`, { method: "DELETE" });
        showToast("Document supprimé du coffre.");
        closeDocumentPreview();
        await Promise.all([loadOverview(), loadDocuments()]);
        if (els.searchInput && typeof els.searchInput.focus === "function") {
          els.searchInput.focus();
        }
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        els.previewDelete.disabled = false;
      }
    });

    els.toggleDoneDeadlines.addEventListener("change", () => {
      state.includeDoneDeadlines = els.toggleDoneDeadlines.checked;
      loadDeadlines();
    });

    els.ledgerForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const body = {
        entry_date: els.ledgerDate.value,
        payee: els.ledgerPayee.value.trim(),
        amount: els.ledgerAmount.value.trim(),
        currency: els.ledgerCurrency.value.trim().toUpperCase() || "EUR",
        category: els.ledgerCategory.value.trim() || "uncategorized",
        memo: els.ledgerMemo.value.trim(),
      };

      els.btnLedgerSubmit.disabled = true;
      try {
        const res = await apiFetch("/api/ledger", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
        showToast(
          res.created
            ? "Écriture enregistrée dans le journal."
            : "Écriture identique déjà présente (idempotent).",
        );
        els.ledgerPayee.value = "";
        els.ledgerAmount.value = "";
        els.ledgerCategory.value = "";
        els.ledgerMemo.value = "";
        await Promise.all([loadLedger(), loadOverview()]);
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        els.btnLedgerSubmit.disabled = false;
      }
    });

    els.btnVerify.addEventListener("click", async () => {
      els.btnVerify.disabled = true;
      setStatusPill("Vérification…", "warn");
      try {
        const report = await apiFetch("/api/verify", { method: "POST" });
        setStatusPill(`Intégrité OK · gén. ${report.generation}`, "ok");
        showToast(
          `Vérification réussie : ${report.documents_checked} doc(s), ${report.audit_entries_checked} entrée(s) d'audit.`,
        );
      } catch (err) {
        setStatusPill("Intégrité en échec", "error");
        showToast(err.message, "error");
      } finally {
        els.btnVerify.disabled = false;
      }
    });
  }

  async function downloadAuthenticatedAsset(url, fallbackFilename, triggerEl) {
    if (!url || url === "#") {
      return;
    }
    if (triggerEl) {
      triggerEl.setAttribute("aria-busy", "true");
    }
    try {
      const response = await window.fetch(url, {
        method: "GET",
        credentials: "same-origin",
      });
      if (response.status === 401) {
        showToast("Session verrouillée. Veuillez déverrouiller le coffre.", "error");
        window.setTimeout(() => {
          window.location.replace("/");
        }, 400);
        return;
      }
      if (!response.ok) {
        let msg = `Erreur HTTP ${response.status}`;
        const contentType = response.headers.get("content-type") || "";
        if (contentType.includes("application/json")) {
          const data = await response.json();
          if (data && data.error) {
            msg = data.error;
          }
        }
        throw new Error(msg);
      }
      const blob = await response.blob();
      const disposition = response.headers.get("content-disposition") || "";
      const match = disposition.match(/filename="([^"]+)"/);
      const filename = match ? match[1] : fallbackFilename;
      const blobUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = blobUrl;
      link.download = filename;
      link.hidden = true;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => {
        URL.revokeObjectURL(blobUrl);
      }, 1000);
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      if (triggerEl) {
        triggerEl.removeAttribute("aria-busy");
      }
    }
  }

  function bindExportLinks() {
    const staticExports = [
      [els.btnExportBackup, "vaultdesk-backup.tar.gz"],
      [els.btnExportCsv, "vaultdesk-ledger.csv"],
      [els.btnExportIcs, "vaultdesk-deadlines.ics"],
    ];
    for (const [anchor, fallbackName] of staticExports) {
      if (!anchor) {
        continue;
      }
      anchor.addEventListener("click", (event) => {
        event.preventDefault();
        downloadAuthenticatedAsset(anchor.getAttribute("href"), fallbackName, anchor);
      });
    }
    if (els.previewDownload) {
      els.previewDownload.addEventListener("click", (event) => {
        event.preventDefault();
        const href = els.previewDownload.getAttribute("href");
        const fallback = state.selectedDocFilename || "document.bin";
        downloadAuthenticatedAsset(href, fallback, els.previewDownload);
      });
    }
  }

  function init() {
    applyTheme(readStoredTheme(), false);
    const today = new Date().toISOString().slice(0, 10);
    if (els.ledgerDate && !els.ledgerDate.value) {
      els.ledgerDate.value = today;
    }
    bindEvents();
    bindExportLinks();
    loadOverview();
    loadDocuments();
  }

  init();
})();
