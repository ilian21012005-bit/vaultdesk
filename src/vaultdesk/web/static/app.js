"use strict";

(() => {
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";

  const state = {
    activeTab: "documents",
    query: "",
    activeTag: "",
    selectedDocId: null,
    includeDoneDeadlines: false,
    searchTimer: null,
  };

  const els = {
    statusPill: document.getElementById("vault-status-pill"),
    btnVerify: document.getElementById("btn-verify"),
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
    uploadFile: document.getElementById("upload-file"),
    uploadFileLabel: document.getElementById("upload-file-label"),
    uploadTags: document.getElementById("upload-tags"),
    btnUpload: document.getElementById("btn-upload"),
    documentsState: document.getElementById("documents-state"),
    documentsList: document.getElementById("documents-list"),
    previewTitle: document.getElementById("preview-title"),
    btnClosePreview: document.getElementById("btn-close-preview"),
    previewEmpty: document.getElementById("preview-empty"),
    previewContent: document.getElementById("preview-content"),
    previewMeta: document.getElementById("preview-meta"),
    previewDownload: document.getElementById("preview-download"),
    previewDelete: document.getElementById("preview-delete"),
    previewDeadlines: document.getElementById("preview-deadlines"),
    previewText: document.getElementById("preview-text"),
    toggleDoneDeadlines: document.getElementById("toggle-done-deadlines"),
    deadlinesState: document.getElementById("deadlines-state"),
    deadlinesList: document.getElementById("deadlines-list"),
    ledgerTotalsBar: document.getElementById("ledger-totals-bar"),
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
  }

  async function loadDocuments() {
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
      setBanner(els.documentsState, "");
      renderDocumentList(data.documents || []);
    } catch (err) {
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
    state.selectedDocId = docId;
    for (const item of els.documentsList.querySelectorAll(".doc-item")) {
      item.classList.toggle("is-selected", item.dataset.docId === String(docId));
    }

    try {
      const doc = await apiFetch(`/api/documents/${docId}`);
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

      els.previewDownload.setAttribute("href", `/api/documents/${doc.id}/download`);
      els.previewDelete.dataset.docId = String(doc.id);

      const dlNodes = [];
      if (!doc.deadlines || doc.deadlines.length === 0) {
        dlNodes.push(el("li", "muted", "Aucune échéance détectée."));
      } else {
        for (const dl of doc.deadlines) {
          const li = el("li");
          li.appendChild(el("span", "", `${dl.due_date} · ${dl.label}`));
          const badgeClass =
            dl.status === "done" ? "badge badge-done" : `badge badge-${dl.urgency}`;
          li.appendChild(el("span", badgeClass, urgencyLabel(dl.urgency, dl.status)));
          dlNodes.push(li);
        }
      }
      els.previewDeadlines.replaceChildren(...dlNodes);

      els.previewText.textContent = doc.extracted_text || "(Aucun texte extrait)";
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function closeDocumentPreview() {
    state.selectedDocId = null;
    els.previewTitle.textContent = "Aperçu du document";
    els.btnClosePreview.hidden = true;
    els.previewContent.hidden = true;
    els.previewEmpty.hidden = false;
    els.previewText.textContent = "";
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
      const data = await apiFetch("/api/ledger");
      setBanner(els.ledgerState, "");
      renderLedger(data.entries || [], data.totals || {});
    } catch (err) {
      setBanner(els.ledgerState, err.message, true);
      els.ledgerTbody.replaceChildren();
    }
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

  function bindEvents() {
    for (const btn of els.tabButtons) {
      btn.addEventListener("click", () => {
        switchTab(btn.dataset.tab);
      });
    }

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

    document.addEventListener("keydown", (event) => {
      if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) {
        return;
      }
      const tag = document.activeElement ? document.activeElement.tagName : "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
        return;
      }
      event.preventDefault();
      switchTab("documents");
      els.searchInput.focus();
    });

    els.uploadFile.addEventListener("change", () => {
      const file = els.uploadFile.files && els.uploadFile.files[0];
      els.uploadFileLabel.textContent = file
        ? `${file.name} (${formatBytes(file.size)})`
        : "Choisir un fichier ou glisser-déposer";
    });

    els.uploadForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const file = els.uploadFile.files && els.uploadFile.files[0];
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
        els.uploadFileLabel.textContent = "Choisir un fichier ou glisser-déposer";
        await Promise.all([loadOverview(), loadDocuments()]);
        await openDocumentPreview(res.document.id);
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        els.btnUpload.disabled = false;
      }
    });

    els.btnClosePreview.addEventListener("click", closeDocumentPreview);

    els.previewDelete.addEventListener("click", async () => {
      const docId = Number(els.previewDelete.dataset.docId);
      if (!docId) {
        return;
      }
      els.previewDelete.disabled = true;
      try {
        await apiFetch(`/api/documents/${docId}`, { method: "DELETE" });
        showToast("Document supprimé du coffre.");
        closeDocumentPreview();
        await Promise.all([loadOverview(), loadDocuments()]);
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

  function init() {
    const today = new Date().toISOString().slice(0, 10);
    if (els.ledgerDate && !els.ledgerDate.value) {
      els.ledgerDate.value = today;
    }
    bindEvents();
    loadOverview();
    loadDocuments();
  }

  init();
})();
