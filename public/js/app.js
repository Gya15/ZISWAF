import {
  ensureDeviceKeyPair,
  importRecipientPublicKey,
  encryptPayloadForPublicKey,
  decryptEnvelopeWithPrivateKey,
  clearAllDemoKeyrings,
} from './crypto.js';
import { apiRequest, setSessionToken, getSessionToken } from './api.js';

const DEFAULT_MUZAKKI_PROFILE = {
  nama: 'Nadia Rahma',
  kode_akun: 'MZ-024',
  surel: 'muzakki@contoh.id',
  telepon: '0812 3456 7024',
  kota: 'Bandung',
};

const state = {
  serverConfig: {
    demo_mode_enabled: false,
    passwordless_demo_login_enabled: false,
  },

  // Portal state: 'Masuk' | 'Daftar' | 'Terdaftar' | 'Gagal'
  portalMode: 'Masuk',
  portalForm: {
    loginEmail: 'muzakki@contoh.id',
    loginPassword: '',
    regName: 'Nadia Rahma',
    regEmail: 'muzakki@contoh.id',
    regPassword: '',
    errorMsg: 'Surel atau kata sandi tidak sesuai. Coba lagi dengan akun contoh.',
    infoNotice: '',
  },

  // Authenticated session
  user: null,
  activeTab: 'Ringkasan',

  // Role datasets
  muzakkiProfile: { ...DEFAULT_MUZAKKI_PROFILE },
  muzakkiTransactions: [],
  muzakkiTotal: 1250000,
  muzakkiComposition: { Zakat: 850000, Infak: 250000, Sedekah: 150000, Wakaf: 0 },
  muzakkiCategoryFilter: '',
  privacyStatus: {
    deletion_status: 'Belum diajukan',
    deletion_retention_note: null,
    export_status: 'Siap ditinjau',
  },

  keuanganTransactions: [],
  keuanganAggregates: {
    total_amount: 125500000,
    total_count: 184,
    category_count: 4,
    identity_access: 'Dibatasi',
    breakdown: {
      Zakat: { amount: 82500000, count: 88 },
      Infak: { amount: 24000000, count: 45 },
      Sedekah: { amount: 12000000, count: 39 },
      Wakaf: { amount: 7000000, count: 12 },
    },
  },
  keuanganSearchRef: 'TRX-0042',
  keuanganCategoryFilter: '',

  verifikasiMaskedAccounts: [],
  accessRequests: [],
  auditData: {
    aks025_status: 'Menunggu',
    log_count: 4,
    control_count: 3,
    logs: [],
    access_history: [],
    compliance: {
      consent_before_access: 'Menunggu',
      consent_expiry: 'Tercatat',
      deletion_on_request: 'Belum diajukan',
    },
  },

  // Dialog / Popup state (15 Figma dialogs)
  dialog: null, // { type, payload }
  notificationTitle: 'Perubahan tersimpan',
  notificationBody: 'Perubahan contoh berhasil disimpan.',

  // Drafts inside modals
  draftProfile: { ...DEFAULT_MUZAKKI_PROFILE },
  draftAddTrx: {
    category: 'Zakat',
    account_code: 'MZ-024',
    amount: 'Rp 500.000',
    date_label: '08 Desember 2026',
  },
  draftMuzakkiTrx: {
    category: 'Zakat',
    amount: 'Rp 250.000',
    payment_method: 'QRIS',
  },
  draftEditTrx: {
    reference_code: 'TRX-0042',
    category: 'Zakat',
    account_code: 'MZ-024',
    amount: 'Rp 850.000',
    status: 'Tercatat',
    display_date_short: '07 Desember 2026',
  },
  draftAccessReq: {
    account_code: 'MZ-024',
    requested_fields: 'Nomor telepon',
    purpose: 'Verifikasi bukti kontribusi',
    expires_label: '15 Des 2026 · 17.00 WIB',
  },
  decryptedVerificationAttr: null,

  // Cryptography & Inspector state
  deviceKeys: {},
  inspectorOpen: false,
  cryptoProof: null,
};

function escapeHtml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatRupiah(num) {
  const n = Number(num || 0);
  return 'Rp ' + n.toLocaleString('id-ID');
}

function renderStatusBadge(status) {
  const isPositive = ['Disetujui', 'Berhasil', 'Tercatat', 'Diterima'].includes(status);
  return `<span class="status-badge ${isPositive ? 'status-badge--positive' : ''}">${escapeHtml(status)}</span>`;
}

function renderBrandIdentity() {
  return `
    <div class="brand-identity">
      <div class="brand-badge">
        <img src="/assets/icons/logo-perisai-centang.svg" width="24" height="24" alt="Logo Amanah" />
      </div>
      <div class="brand-text">
        <span class="brand-text__top">ZISWAF DIGITAL</span>
        <span class="brand-text__bottom">AMANAH</span>
      </div>
    </div>
  `;
}

function renderAppHeader(roleLabel) {
  return `
    <header class="app-header">
      <div class="app-header__device">
        <span>9:41</span>
        <span>5G &nbsp;▰</span>
      </div>
      <div class="app-header__bar">
        ${renderBrandIdentity()}
        <div class="session-info">
          <span class="session-info__role">${escapeHtml(roleLabel)}</span>
          <button type="button" class="session-info__logout" data-action="logout">Keluar →</button>
        </div>
      </div>
    </header>
  `;
}

function getNavItemsForRole(roleId) {
  switch (roleId) {
    case 'MUZAKKI':
      return [
        { id: 'Ringkasan', label: 'Ringkasan', icon: 'ikon-home.svg' },
        { id: 'Transaksi', label: 'Transaksi', icon: 'ikon-list.svg' },
        { id: 'Akses Data', label: 'Akses Data', icon: 'ikon-key.svg' },
        { id: 'Privasi', label: 'Privasi', icon: 'ikon-lock.svg' },
        { id: 'Profil', label: 'Profil', icon: 'ikon-person.svg' },
      ];
    case 'ADMIN_KEUANGAN':
      return [
        { id: 'Ringkasan', label: 'Ringkasan', icon: 'ikon-home.svg' },
        { id: 'Transaksi', label: 'Transaksi', icon: 'ikon-list.svg' },
        { id: 'Laporan', label: 'Laporan', icon: 'ikon-list.svg' },
      ];
    case 'ADMIN_VERIFIKASI':
      return [
        { id: 'Ringkasan', label: 'Ringkasan', icon: 'ikon-home.svg' },
        { id: 'Pilih Muzakki', label: 'Pilih Muzakki', icon: 'ikon-person.svg' },
        { id: 'Riwayat', label: 'Riwayat', icon: 'ikon-list.svg' },
      ];
    case 'AUDITOR_SYARIAH':
      return [
        { id: 'Ringkasan', label: 'Ringkasan', icon: 'ikon-home.svg' },
        { id: 'Log Aktivitas', label: 'Log Aktivitas', icon: 'ikon-list.svg' },
        { id: 'Riwayat Akses', label: 'Riwayat Akses', icon: 'ikon-key.svg' },
        { id: 'Kepatuhan', label: 'Kepatuhan', icon: 'ikon-lock.svg' },
      ];
    default:
      return [];
  }
}

function renderBottomNav(roleId, activeTab) {
  const effectiveTab = activeTab === 'Pencarian' ? 'Transaksi' : activeTab;
  const items = getNavItemsForRole(roleId);
  return `
    <nav class="bottom-nav" aria-label="Navigasi utama">
      ${items
        .map((item) => {
          const isActive = item.id === effectiveTab;
          return `
            <button
              type="button"
              class="bottom-nav__item ${isActive ? 'bottom-nav__item--active' : ''}"
              data-action="switch-tab"
              data-tab="${escapeHtml(item.id)}"
            >
              <span class="bottom-nav__icon">
                <img src="/assets/icons/${escapeHtml(item.icon)}" width="20" height="20" alt="" />
              </span>
              <span class="bottom-nav__label">${escapeHtml(item.label)}</span>
            </button>
          `;
        })
        .join('')}
    </nav>
  `;
}

// ============================================================================
// PORTAL AKUN (4 Varian Figma: Masuk, Daftar, Terdaftar, Gagal)
// ============================================================================
function renderPortalScreen() {
  const mode = state.portalMode;
  const f = state.portalForm;

  const heading =
    mode === 'Terdaftar'
      ? 'Akun terdaftar'
      : mode === 'Daftar'
      ? 'Buat akun Muzakki'
      : 'Masuk ke Amanah';

  const subtitle =
    mode === 'Terdaftar'
      ? 'Akun contoh Muzakki berhasil dibuat. Silakan masuk untuk melanjutkan.'
      : mode === 'Daftar'
      ? 'Pendaftaran mandiri hanya untuk Muzakki. Akun petugas ditetapkan oleh pengelola.'
      : 'Gunakan akun Anda. Dasbor terbuka sesuai peran yang ditetapkan.';

  let bodyHtml = '';

  if (mode === 'Masuk' || mode === 'Gagal') {
    bodyHtml = `
      ${
        mode === 'Gagal'
          ? `
            <div class="soft-callout soft-callout--compact" role="alert">
              <p class="soft-callout__title">Gagal masuk</p>
              <p class="soft-callout__desc">${escapeHtml(f.errorMsg)}</p>
            </div>
          `
          : f.infoNotice
          ? `
            <div class="soft-callout soft-callout--compact" role="status">
              <p class="soft-callout__title">Verifikasi kata sandi diperlukan</p>
              <p class="soft-callout__desc">${escapeHtml(f.infoNotice)}</p>
            </div>
          `
          : ''
      }
      <div class="form-field">
        <label class="form-field__label" for="inputLoginEmail">Alamat surel</label>
        <input
          id="inputLoginEmail"
          class="form-field__input"
          type="email"
          value="${escapeHtml(f.loginEmail)}"
          data-bind="loginEmail"
          autocomplete="username"
        />
      </div>
      <div class="form-field">
        <label class="form-field__label" for="inputLoginPassword">Kata sandi</label>
        <input
          id="inputLoginPassword"
          class="form-field__input"
          type="password"
          value="${escapeHtml(f.loginPassword)}"
          placeholder="••••••••••"
          data-bind="loginPassword"
          autocomplete="current-password"
        />
      </div>
      <button type="button" class="btn btn--utama" data-action="login-submit">Masuk</button>
      ${
        mode === 'Masuk' && state.serverConfig.demo_mode_enabled
          ? `<button type="button" class="btn btn--sekunder" data-action="login-simulate-fail">Simulasikan gagal masuk</button>`
          : mode === 'Gagal'
          ? `<button type="button" class="btn btn--sekunder" data-action="portal-mode" data-mode="Masuk">Coba lagi</button>`
          : ''
      }
      ${
        state.serverConfig.demo_mode_enabled
          ? `
            <p class="overline-muted">AKUN DEMO DENGAN PERAN YANG SUDAH DITETAPKAN (MODE PENGEMBANGAN)</p>
            <div class="demo-cred-card" aria-label="Informasi akun demo pengembangan">
              <p class="soft-callout__title">Daftar Kredensial Akun Demo (4 Peran)</p>
              <div class="demo-cred-list">
                <div class="demo-cred-row">
                  <span class="demo-cred-row__role">Muzakki (MZ-024)</span>
                  <span class="demo-cred-row__email">muzakki@contoh.id</span>
                </div>
                <div class="demo-cred-row">
                  <span class="demo-cred-row__role">Admin Keuangan</span>
                  <span class="demo-cred-row__email">keuangan@amanah.id</span>
                </div>
                <div class="demo-cred-row">
                  <span class="demo-cred-row__role">Admin Verifikasi</span>
                  <span class="demo-cred-row__email">verifikasi@amanah.id</span>
                </div>
                <div class="demo-cred-row">
                  <span class="demo-cred-row__role">Auditor Syariah</span>
                  <span class="demo-cred-row__email">auditor@amanah.id</span>
                </div>
              </div>
              <div class="demo-cred-pass">
                <span>Kata sandi seluruh akun demo:</span>
                <code>amanah2026</code>
              </div>
              <p class="helper-caption">Pilih peran di bawah untuk mengisi surel, masukkan kata sandi di atas, lalu klik Masuk.</p>
            </div>
            <button type="button" class="btn btn--sekunder" data-action="demo-login" data-role="MUZAKKI">Muzakki (MZ-024)</button>
            <button type="button" class="btn btn--sekunder" data-action="demo-login" data-role="ADMIN_KEUANGAN">Admin Keuangan</button>
            <button type="button" class="btn btn--sekunder" data-action="demo-login" data-role="ADMIN_VERIFIKASI">Admin Verifikasi</button>
            <button type="button" class="btn btn--sekunder" data-action="demo-login" data-role="AUDITOR_SYARIAH">Auditor Syariah</button>
          `
          : ''
      }
      <button type="button" class="btn btn--sekunder" data-action="portal-mode" data-mode="Daftar">Belum punya akun? Daftar</button>
    `;
  } else if (mode === 'Daftar') {
    bodyHtml = `
      <div class="form-field">
        <label class="form-field__label" for="inputRegName">Nama lengkap</label>
        <input id="inputRegName" class="form-field__input" type="text" value="${escapeHtml(f.regName)}" data-bind="regName" />
      </div>
      <div class="form-field">
        <label class="form-field__label" for="inputRegEmail">Alamat surel</label>
        <input id="inputRegEmail" class="form-field__input" type="email" value="${escapeHtml(f.regEmail)}" data-bind="regEmail" />
      </div>
      <div class="form-field">
        <label class="form-field__label" for="inputRegPassword">Kata sandi</label>
        <input id="inputRegPassword" class="form-field__input" type="password" value="${escapeHtml(f.regPassword)}" placeholder="••••••••••" data-bind="regPassword" />
      </div>
      <p class="helper-caption">Data contoh untuk simulasi; jangan masukkan data pribadi.</p>
      <button type="button" class="btn btn--utama" data-action="register-submit">Buat akun contoh</button>
      <button type="button" class="btn btn--sekunder" data-action="portal-mode" data-mode="Masuk">Kembali ke masuk</button>
    `;
  } else if (mode === 'Terdaftar') {
    bodyHtml = `
      <button type="button" class="btn btn--utama" data-action="portal-mode" data-mode="Masuk">Kembali ke masuk</button>
    `;
  }

  return `
    <div class="portal-status-bar">
      <span>9:41</span>
      <span>5G &nbsp;▰</span>
    </div>
    <div class="scroll-area">
      <div class="screen-content screen-content--portal">
        ${renderBrandIdentity()}
        <div class="hero-card hero-card--portal">
          <p class="hero-card__overline">PLATFORM PENGELOLAAN ZISWAF</p>
          <h1 class="hero-card__title hero-card__title--portal">Menjaga amanah,<br />melindungi data.</h1>
          <p class="hero-card__desc">Satu ruang untuk zakat, infak, sedekah, dan wakaf dengan akses data sesuai peran.</p>
        </div>
        <h2 class="heading-serif heading-serif--portal">${escapeHtml(heading)}</h2>
        <p class="section-subtitle ${mode === 'Terdaftar' ? 'section-subtitle--ink' : ''}">${escapeHtml(subtitle)}</p>
        ${bodyHtml}
      </div>
    </div>
  `;
}

// ============================================================================
// RUANG MUZAKKI (5 Tab Figma: Ringkasan, Transaksi, Akses Data, Privasi, Profil)
// ============================================================================
function getPrimaryAks025() {
  return (
    state.accessRequests.find((r) => r.request_code === 'AKS-025') ||
    state.accessRequests[0] || {
      request_code: 'AKS-025',
      account_code: 'MZ-024',
      admin_role_label: 'Admin Verifikasi',
      requested_fields: 'Nomor telepon',
      purpose: 'Verifikasi bukti kontribusi',
      status: 'Menunggu',
      display_expires_short: 'Hingga 15 Des 2026',
      display_expires_full: '15 Des 2026 · 17.00 WIB',
    }
  );
}

function renderMuzakkiContent() {
  const tab = state.activeTab;
  const firstName = (state.muzakkiProfile.nama || 'Nadia').split(' ')[0];
  const total = state.muzakkiTotal || 0;
  const comp = state.muzakkiComposition;
  const aks = getPrimaryAks025();

  const pct = (val) => {
    if (!total || !val) return 0;
    return Math.min(100, Math.round((val / total) * 100));
  };

  if (tab === 'Ringkasan') {
    return `
      <div class="screen-content">
        <p class="overline-role">MUZAKKI  /  DESEMBER 2026</p>
        <h1 class="heading-serif">Ringkasan kontribusi</h1>
        <div class="hero-card">
          <p class="hero-card__overline">KONTRIBUSI SAYA</p>
          <h2 class="hero-card__title hero-card__title--greeting">Assalamu’alaikum, ${escapeHtml(firstName)}</h2>
          <p class="hero-card__desc">Lihat kontribusi Anda dan tentukan siapa yang dapat mengakses data Anda.</p>
          <p class="hero-card__overline hero-card__overline--semi">TOTAL BULAN INI</p>
          <p class="hero-card__metric hero-card__metric--lg">${escapeHtml(formatRupiah(total))}</p>
          <p class="hero-card__note">${state.muzakkiTransactions.length} kontribusi tercatat pada akun ${escapeHtml(state.user?.account_code || 'MZ-024')}</p>
        </div>

        <button type="button" class="btn btn--utama" data-action="open-muzakki-contribute">+ Tunaikan ZISWAF</button>

        <div class="surface-card">
          <h3 class="surface-card__title">Komposisi dana</h3>
          ${['Zakat', 'Infak', 'Sedekah', 'Wakaf']
            .map(
              (cat) => `
                <div class="kv-row">
                  <span class="kv-row__label">${cat}</span>
                  <span class="kv-row__val">${escapeHtml(formatRupiah(comp[cat] || 0))}</span>
                </div>
                <div class="progress-track">
                  <div class="progress-fill" style="width: ${pct(comp[cat] || 0)}%"></div>
                </div>
              `
            )
            .join('')}
        </div>

        <h3 class="section-heading-md">Pemberitahuan</h3>
        <div class="soft-callout">
          <p class="soft-callout__title">Permintaan akses ${escapeHtml(aks.request_code)}</p>
          <p class="soft-callout__desc">Cek status sebelum memberikan izin.</p>
        </div>
        <button type="button" class="btn btn--sekunder" data-action="switch-tab" data-tab="Akses Data">Buka Akses Data</button>

        <div class="soft-callout">
          <p class="soft-callout__title">Kontribusi tercatat</p>
          <p class="soft-callout__desc">Zakat TRX-0042 diterima pada 07 Desember.</p>
        </div>
        <button type="button" class="btn btn--sekunder" data-action="open-trx-detail" data-ref="TRX-0042">Lihat detail kontribusi</button>
      </div>
    `;
  }

  if (tab === 'Transaksi') {
    const filtered = state.muzakkiCategoryFilter
      ? state.muzakkiTransactions.filter((t) => t.category === state.muzakkiCategoryFilter)
      : state.muzakkiTransactions;

    return `
      <div class="screen-content">
        <p class="overline-role">MUZAKKI  /  DESEMBER 2026</p>
        <h1 class="heading-serif">Riwayat transaksi</h1>
        <div class="hero-card">
          <p class="hero-card__overline">TOTAL KONTRIBUSI</p>
          <p class="hero-card__metric hero-card__metric--white">${escapeHtml(formatRupiah(total))}</p>
          <p class="hero-card__desc">${escapeHtml(state.muzakkiTransactions.length)} transaksi diterima · Desember 2026</p>
          <p class="hero-card__note">Tercatat dengan kode pseudonim ${escapeHtml(state.user?.account_code || 'MZ-024')}</p>
        </div>

        <button type="button" class="btn btn--utama" data-action="open-muzakki-contribute">+ Tunaikan ZISWAF</button>

        <div class="filter-pills" role="group" aria-label="Filter kategori">
          ${['', 'Zakat', 'Infak', 'Sedekah', 'Wakaf']
            .map(
              (cat) => `
                <button
                  type="button"
                  class="chip-btn ${state.muzakkiCategoryFilter === cat ? 'chip-btn--active' : ''}"
                  data-action="filter-muzakki-cat"
                  data-cat="${cat}"
                >
                  ${cat || 'Semua'}
                </button>
              `
            )
            .join('')}
        </div>

        ${filtered
          .map(
            (t) => `
              <button
                type="button"
                class="surface-card surface-card--compact surface-card--interactive"
                data-action="open-trx-detail"
                data-ref="${escapeHtml(t.reference_code)}"
              >
                <div class="trx-card__top">
                  <span class="trx-card__ref">${escapeHtml(t.reference_code)}</span>
                  ${renderStatusBadge(t.status || 'Berhasil')}
                </div>
                <div class="trx-card__main">
                  <span class="trx-card__cat">${escapeHtml(t.category)}</span>
                  <span class="trx-card__amount">${escapeHtml(formatRupiah(t.amount))}</span>
                </div>
                <p class="trx-card__meta">${escapeHtml(t.display_date_short)} · ${escapeHtml(t.payment_method || 'Transfer bank')}</p>
              </button>
            `
          )
          .join('')}
      </div>
    `;
  }

  if (tab === 'Akses Data') {
    return `
      <div class="screen-content">
        <p class="overline-role">MUZAKKI  /  DESEMBER 2026</p>
        <h1 class="heading-serif">Akses Data</h1>
        <div class="soft-callout">
          <p class="soft-callout__title">Anda memegang kendali</p>
          <p class="soft-callout__desc">Admin Verifikasi tidak dapat melihat atribut yang diminta sebelum Anda menyetujui akses.</p>
        </div>

        <div class="surface-card surface-card--compact">
          <div class="aks-card__top">
            <span class="aks-card__code">${escapeHtml(aks.request_code)}</span>
            ${renderStatusBadge(aks.status)}
          </div>
          <p class="aks-card__title">${escapeHtml(aks.purpose)}</p>
          <p class="aks-card__meta">${escapeHtml(aks.admin_role_label)} · ${escapeHtml(aks.account_code)}</p>
          <p class="aks-card__meta">${escapeHtml(aks.requested_fields)} · ${escapeHtml(aks.display_expires_short)}</p>
        </div>

        <button type="button" class="btn btn--utama" data-action="open-dialog" data-dialog="Akses">Tinjau permintaan</button>
        <p class="helper-caption">Keputusan hanya berlaku untuk permintaan ini. Persetujuan dapat dicabut dari menu Privasi.</p>
      </div>
    `;
  }

  if (tab === 'Privasi') {
    return `
      <div class="screen-content">
        <p class="overline-role">MUZAKKI  /  DESEMBER 2026</p>
        <h1 class="heading-serif">Privasi dan hak data</h1>

        <div class="surface-card">
          <h2 class="surface-card__title">Persetujuan akses</h2>
          <p class="field-stack__value">${escapeHtml(aks.request_code)} · ${escapeHtml(aks.requested_fields)}</p>
          <p class="helper-caption">${escapeHtml(aks.admin_role_label)}</p>
          <p class="field-stack__value field-stack__value--green">${escapeHtml(aks.status)}</p>
          <button type="button" class="btn btn--sekunder" data-action="open-dialog" data-dialog="Privasi">Tinjau / cabut persetujuan</button>
        </div>

        <div class="surface-card">
          <h2 class="surface-card__title">Ekspor data pribadi</h2>
          <p class="section-subtitle">Tinjau cakupan salinan data Anda.</p>
          <button type="button" class="btn btn--sekunder" data-action="open-dialog" data-dialog="Ekspor">Tinjau ekspor</button>
        </div>

        <div class="surface-card">
          <h2 class="surface-card__title">Penghapusan data</h2>
          <p class="helper-caption">Status permintaan</p>
          <p class="field-stack__value">${escapeHtml(state.privacyStatus.deletion_status)}</p>
          ${
            state.privacyStatus.deletion_retention_note
              ? `<p class="helper-caption">${escapeHtml(state.privacyStatus.deletion_retention_note)}</p>`
              : ''
          }
          <button type="button" class="btn btn--sekunder" data-action="open-dialog" data-dialog="Hapus">Ajukan penghapusan</button>
        </div>
      </div>
    `;
  }

  // Tab === 'Profil'
  const p = state.muzakkiProfile;
  return `
    <div class="screen-content">
      <p class="overline-role">MUZAKKI  /  DESEMBER 2026</p>
      <h1 class="heading-serif">Profil saya</h1>
      <p class="section-subtitle">Data di halaman ini hanya ditampilkan pada akun Anda.</p>

      <div class="surface-card">
        <h2 class="surface-card__title">Data pribadi</h2>
        <div class="field-stack">
          <span class="field-stack__label">Nama lengkap</span>
          <span class="field-stack__value">${escapeHtml(p.nama)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Kode akun</span>
          <span class="field-stack__value">${escapeHtml(p.kode_akun)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Alamat surel</span>
          <span class="field-stack__value">${escapeHtml(p.surel)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Nomor telepon</span>
          <span class="field-stack__value">${escapeHtml(p.telepon)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Kota domisili</span>
          <span class="field-stack__value">${escapeHtml(p.kota)}</span>
        </div>
      </div>

      <button type="button" class="btn btn--utama" data-action="open-dialog" data-dialog="Profil">Edit profil</button>
    </div>
  `;
}

// ============================================================================
// RUANG ADMIN KEUANGAN (4 Tampilan Figma: Ringkasan, Transaksi, Laporan, Pencarian)
// ============================================================================
function renderKeuanganContent() {
  const tab = state.activeTab;
  const agg = state.keuanganAggregates;

  if (tab === 'Ringkasan') {
    return `
      <div class="screen-content">
        <p class="overline-role">ADMIN KEUANGAN  /  DESEMBER 2026</p>
        <h1 class="heading-serif">Ringkasan keuangan</h1>

        <div class="hero-card">
          <p class="hero-card__overline">PEMANTAUAN DANA</p>
          <h2 class="hero-card__title">Arus dana ZISWAF</h2>
          <p class="hero-card__desc">Kelola pencatatan dan pelaporan tanpa membuka identitas Muzakki.</p>
          <p class="hero-card__overline hero-card__overline--semi">TOTAL DANA TERCATAT</p>
          <p class="hero-card__metric">${escapeHtml(formatRupiah(agg.total_amount))}</p>
          <p class="hero-card__note">Ringkasan data awal simulasi</p>
        </div>

        <div class="surface-card">
          <div class="kv-row">
            <span class="kv-row__label kv-row__label--ink">Transaksi periode ini</span>
            <span class="kv-row__val kv-row__val--green">${escapeHtml(agg.total_count)}</span>
          </div>
          <div class="kv-row">
            <span class="kv-row__label kv-row__label--ink">Kategori dana</span>
            <span class="kv-row__val kv-row__val--green">${escapeHtml(agg.category_count)}</span>
          </div>
          <div class="kv-row">
            <span class="kv-row__label kv-row__label--ink">Akses identitas</span>
            <span class="kv-row__val kv-row__val--green">${escapeHtml(agg.identity_access)}</span>
          </div>
        </div>

        <div class="soft-callout">
          <p class="soft-callout__title">Kode akun saja</p>
          <p class="soft-callout__desc">Zakat, infak, sedekah, dan wakaf. Data identitas tidak tersedia untuk role keuangan.</p>
        </div>

        <button type="button" class="btn btn--utama" data-action="switch-tab" data-tab="Transaksi">Buka transaksi</button>
        <button type="button" class="btn btn--sekunder" data-action="switch-tab" data-tab="Laporan">Buka laporan</button>
      </div>
    `;
  }

  if (tab === 'Laporan') {
    return `
      <div class="screen-content">
        <p class="overline-role">ADMIN KEUANGAN  /  DESEMBER 2026</p>
        <h1 class="heading-serif">Laporan transaksi</h1>
        <p class="section-subtitle">Ringkasan agregat · Desember 2026 · Data contoh.</p>

        <div class="hero-card">
          <p class="hero-card__overline">DANA TERCATAT</p>
          <p class="hero-card__metric hero-card__metric--white">${escapeHtml(formatRupiah(agg.total_amount))}</p>
          <p class="hero-card__desc">${escapeHtml(agg.total_count)} transaksi · Seluruh kategori</p>
          <p class="hero-card__note">Ringkasan data awal simulasi</p>
        </div>

        ${['Zakat', 'Infak', 'Sedekah', 'Wakaf']
          .map((cat) => {
            const item = agg.breakdown[cat] || { amount: 0, count: 0 };
            return `
              <div class="surface-card">
                <div class="kv-row">
                  <span class="kv-row__label kv-row__label--ink">${cat}</span>
                  <span class="kv-row__val kv-row__val--green">${escapeHtml(formatRupiah(item.amount))}</span>
                </div>
                <p class="helper-caption">${escapeHtml(item.count)} transaksi</p>
              </div>
            `;
          })
          .join('')}
      </div>
    `;
  }

  // Tab === 'Transaksi' atau 'Pencarian'
  const isSearchMode = tab === 'Pencarian';
  let list = state.keuanganTransactions;
  if (isSearchMode && state.keuanganSearchRef.trim()) {
    const q = state.keuanganSearchRef.trim().toUpperCase();
    list = list.filter(
      (t) =>
        t.reference_code.toUpperCase().includes(q) ||
        t.account_code.toUpperCase().includes(q)
    );
  }
  if (state.keuanganCategoryFilter) {
    list = list.filter((t) => t.category === state.keuanganCategoryFilter);
  }

  return `
    <div class="screen-content">
      <p class="overline-role">ADMIN KEUANGAN  /  DESEMBER 2026</p>
      <h1 class="heading-serif">${isSearchMode ? 'Hasil pencarian' : 'Transaksi keuangan'}</h1>
      <p class="section-subtitle">Catatan menggunakan kode akun, bukan identitas lengkap.</p>

      <div class="form-field">
        <label class="form-field__label" for="inputSearchRef">Cari referensi</label>
        <input
          id="inputSearchRef"
          class="form-field__input"
          type="text"
          value="${escapeHtml(state.keuanganSearchRef)}"
          data-bind="keuanganSearchRef"
          placeholder="TRX-0042"
        />
      </div>

      ${
        isSearchMode
          ? `<button type="button" class="btn btn--sekunder" data-action="keuangan-show-all">Tampilkan semua transaksi</button>`
          : `<button type="button" class="btn btn--sekunder" data-action="keuangan-search">Cari transaksi contoh</button>`
      }

      <div class="filter-pills" role="group" aria-label="Filter kategori ZISWAF">
        ${['', 'Zakat', 'Infak', 'Sedekah', 'Wakaf']
          .map(
            (cat) => `
              <button
                type="button"
                class="chip-btn ${state.keuanganCategoryFilter === cat ? 'chip-btn--active' : ''}"
                data-action="filter-keuangan-cat"
                data-cat="${cat}"
              >
                ${cat || 'Semua'}
              </button>
            `
          )
          .join('')}
      </div>

      <button type="button" class="btn btn--utama" data-action="open-dialog" data-dialog="Tambah">+ Tambah transaksi</button>

      ${list
        .map(
          (t) => `
            <button
              type="button"
              class="surface-card surface-card--compact surface-card--interactive"
              data-action="open-kelola-trx"
              data-ref="${escapeHtml(t.reference_code)}"
            >
              <div class="trx-card__top">
                <span class="trx-card__ref">${escapeHtml(t.reference_code)}</span>
                ${renderStatusBadge(t.status)}
              </div>
              <div class="trx-card__main">
                <span class="trx-card__cat">${escapeHtml(t.category)}</span>
                <span class="trx-card__amount">${escapeHtml(formatRupiah(t.amount))}</span>
              </div>
              <p class="trx-card__meta">${escapeHtml(t.account_code)} · ${escapeHtml(t.display_date_short)}</p>
            </button>
          `
        )
        .join('')}
    </div>
  `;
}

// ============================================================================
// RUANG ADMIN VERIFIKASI (3 Tab Figma: Ringkasan, Pilih Muzakki, Riwayat)
// ============================================================================
function renderVerifikasiContent() {
  const tab = state.activeTab;
  const aks = getPrimaryAks025();

  if (tab === 'Ringkasan') {
    const historicalCount = Math.max(1, state.accessRequests.length - 1);
    return `
      <div class="screen-content">
        <p class="overline-role">ADMIN VERIFIKASI  /  DESEMBER 2026</p>
        <h1 class="heading-serif">Ringkasan verifikasi</h1>

        <div class="hero-card">
          <p class="hero-card__overline">VERIFIKASI BERBASIS IZIN</p>
          <h2 class="hero-card__title">Akses hanya dengan persetujuan</h2>
          <p class="hero-card__desc">Pilih atribut yang benar-benar diperlukan untuk tujuan verifikasi.</p>
          <p class="hero-card__overline">KASUS DEMO</p>
          <p class="hero-card__metric">${escapeHtml(aks.request_code)}</p>
        </div>

        <div class="surface-card">
          <div class="kv-row">
            <span class="kv-row__label">Status saat ini</span>
            <span class="kv-row__val kv-row__val--green">${escapeHtml(aks.status)}</span>
          </div>
          <div class="kv-row">
            <span class="kv-row__label">Permintaan historis</span>
            <span class="kv-row__val kv-row__val--green">${escapeHtml(historicalCount)}</span>
          </div>
          <div class="kv-row">
            <span class="kv-row__label">Masa akses maksimum</span>
            <span class="kv-row__val kv-row__val--green">7 hari</span>
          </div>
        </div>

        <button
          type="button"
          class="surface-card surface-card--compact surface-card--interactive"
          data-action="open-verifikasi-detail"
          data-code="${escapeHtml(aks.request_code)}"
        >
          <div class="aks-card__top">
            <span class="aks-card__code">${escapeHtml(aks.request_code)}</span>
            ${renderStatusBadge(aks.status)}
          </div>
          <p class="aks-card__title">${escapeHtml(aks.purpose)}</p>
          <p class="aks-card__meta">${escapeHtml(aks.admin_role_label)} · ${escapeHtml(aks.account_code)}</p>
          <p class="aks-card__meta">${escapeHtml(aks.requested_fields)} · ${escapeHtml(aks.display_expires_short)}</p>
        </button>

        <button type="button" class="btn btn--utama" data-action="switch-tab" data-tab="Pilih Muzakki">Pilih akun Muzakki</button>
        <button type="button" class="btn btn--sekunder" data-action="switch-tab" data-tab="Riwayat">Lihat riwayat</button>
      </div>
    `;
  }

  if (tab === 'Pilih Muzakki') {
    const mz024 = state.verifikasiMaskedAccounts.find((a) => a.account_code === 'MZ-024') || {
      account_code: 'MZ-024',
      masked_email: 'm••••••@contoh.id',
      status_label: 'Aktif · Data pribadi terkunci',
    };
    const otherAccounts = state.verifikasiMaskedAccounts.filter((a) => a.account_code !== 'MZ-024');

    return `
      <div class="screen-content">
        <p class="overline-role">ADMIN VERIFIKASI  /  DESEMBER 2026</p>
        <h1 class="heading-serif">Pilih akun Muzakki</h1>

        <div class="soft-callout">
          <p class="soft-callout__title">Akun tersamarkan</p>
          <p class="soft-callout__desc">Pemilihan akun tidak memberikan akses ke data pribadi.</p>
        </div>

        <div class="surface-card surface-card--compact">
          <p class="surface-card__title">${escapeHtml(mz024.account_code)}</p>
          <p class="section-subtitle">${escapeHtml(mz024.masked_email)}</p>
          <p class="activity-card__ref">${escapeHtml(mz024.status_label)}</p>
        </div>
        <button
          type="button"
          class="btn btn--utama"
          data-action="select-muzakki-account"
          data-account="${escapeHtml(mz024.account_code)}"
        >
          Pilih akun ${escapeHtml(mz024.account_code)}
        </button>

        ${otherAccounts
          .slice(0, 2)
          .map(
            (acc) => `
              <div class="surface-card surface-card--compact">
                <p class="surface-card__title">${escapeHtml(acc.account_code)}</p>
                <p class="section-subtitle">${escapeHtml(acc.masked_email)}</p>
                <p class="activity-card__ref">${escapeHtml(acc.status_label)}</p>
                <button
                  type="button"
                  class="btn btn--sekunder"
                  data-action="select-muzakki-account"
                  data-account="${escapeHtml(acc.account_code)}"
                >
                  Pilih akun ${escapeHtml(acc.account_code)}
                </button>
              </div>
            `
          )
          .join('')}
      </div>
    `;
  }

  // Tab === 'Riwayat'
  return `
    <div class="screen-content">
      <p class="overline-role">ADMIN VERIFIKASI  /  DESEMBER 2026</p>
      <h1 class="heading-serif">Riwayat permintaan</h1>
      <p class="section-subtitle">Pantau status dan masa berlaku setiap permintaan.</p>

      <button type="button" class="btn btn--utama" data-action="switch-tab" data-tab="Pilih Muzakki">+ Buat permintaan</button>

      ${state.accessRequests
        .map((r) => {
          if (r.request_code === 'AKS-019') {
            return `
              <button
                type="button"
                class="surface-card surface-card--compact surface-card--interactive"
                data-action="open-verifikasi-detail"
                data-code="${escapeHtml(r.request_code)}"
              >
                <p class="aks-card__title">${escapeHtml(r.request_code)} · ${escapeHtml(r.account_code)}</p>
                <p class="field-stack__value">${escapeHtml(r.purpose)}</p>
                <p class="aks-card__meta">${escapeHtml(r.status)} · ${escapeHtml(r.display_expires_short)}</p>
              </button>
            `;
          }
          return `
            <button
              type="button"
              class="surface-card surface-card--compact surface-card--interactive"
              data-action="open-verifikasi-detail"
              data-code="${escapeHtml(r.request_code)}"
            >
              <div class="aks-card__top">
                <span class="aks-card__code">${escapeHtml(r.request_code)}</span>
                ${renderStatusBadge(r.status)}
              </div>
              <p class="aks-card__title">${escapeHtml(r.purpose)}</p>
              <p class="aks-card__meta">${escapeHtml(r.admin_role_label)} · ${escapeHtml(r.account_code)}</p>
              <p class="aks-card__meta">${escapeHtml(r.requested_fields)} · ${escapeHtml(r.display_expires_short)}</p>
            </button>
          `;
        })
        .join('')}
    </div>
  `;
}

// ============================================================================
// RUANG AUDITOR SYARIAH (4 Tab Figma: Ringkasan, Log Aktivitas, Riwayat Akses, Kepatuhan)
// ============================================================================
function renderAuditorContent() {
  const tab = state.activeTab;
  const aud = state.auditData;

  if (tab === 'Ringkasan') {
    return `
      <div class="screen-content">
        <p class="overline-role">AUDITOR SYARIAH  /  DESEMBER 2026</p>
        <h1 class="heading-serif">Ringkasan audit syariah</h1>

        <div class="hero-card">
          <p class="hero-card__overline">MODE AUDIT • HANYA BACA</p>
          <h2 class="hero-card__title">Pengawasan berbasis metadata</h2>
          <p class="hero-card__desc">Log dan jejak persetujuan tidak menampilkan identitas pribadi.</p>
          <p class="hero-card__overline">SAMPEL LOG HISTORIS</p>
          <p class="hero-card__metric">${escapeHtml(aud.log_count)} aktivitas</p>
        </div>

        <div class="surface-card">
          <div class="kv-row">
            <span class="kv-row__label">Kasus akses AKS-025</span>
            <span class="kv-row__val kv-row__val--green">${escapeHtml(aud.aks025_status)}</span>
          </div>
          <div class="kv-row">
            <span class="kv-row__label">Log historis</span>
            <span class="kv-row__val kv-row__val--green">${escapeHtml(aud.log_count)} aktivitas</span>
          </div>
          <div class="kv-row">
            <span class="kv-row__label">Laporan prosedur</span>
            <span class="kv-row__val kv-row__val--green">${escapeHtml(aud.control_count)} kontrol</span>
          </div>
        </div>

        <h3 class="section-heading-md">Aktivitas terbaru</h3>
        ${aud.logs
          .slice(0, 3)
          .map(
            (log) => `
              <div class="surface-card surface-card--compact">
                <p class="activity-card__title">${escapeHtml(log.action)}</p>
                <p class="activity-card__ref">${escapeHtml(log.display_ref)}</p>
                <p class="activity-card__time">${escapeHtml(log.display_time)}</p>
              </div>
            `
          )
          .join('')}

        <button type="button" class="btn btn--utama" data-action="switch-tab" data-tab="Log Aktivitas">Buka Log Aktivitas</button>
        <button type="button" class="btn btn--sekunder" data-action="switch-tab" data-tab="Kepatuhan">Tinjau kepatuhan</button>
      </div>
    `;
  }

  if (tab === 'Log Aktivitas') {
    return `
      <div class="screen-content">
        <p class="overline-role">AUDITOR SYARIAH  /  DESEMBER 2026</p>
        <h1 class="heading-serif">Log aktivitas</h1>

        <div class="soft-callout">
          <p class="soft-callout__title">Tampilan metadata</p>
          <p class="soft-callout__desc">Peran, tindakan, waktu, dan referensi objek ditampilkan tanpa identitas pribadi.</p>
        </div>

        ${aud.logs
          .map(
            (log) => `
              <div class="surface-card surface-card--compact">
                <p class="activity-card__title">${escapeHtml(log.action)}</p>
                <p class="activity-card__ref">${escapeHtml(log.display_ref)}</p>
                <p class="activity-card__time">${escapeHtml(log.display_time)}</p>
              </div>
            `
          )
          .join('')}
      </div>
    `;
  }

  if (tab === 'Riwayat Akses') {
    return `
      <div class="screen-content">
        <p class="overline-role">AUDITOR SYARIAH  /  DESEMBER 2026</p>
        <h1 class="heading-serif">Riwayat akses</h1>
        <p class="section-subtitle">Jejak permintaan dan keputusan persetujuan, tanpa nilai atribut.</p>

        ${aud.access_history
          .map(
            (item) => `
              <div class="surface-card">
                <h2 class="surface-card__title">${escapeHtml(item.request_code)}</h2>
                <div class="kv-row">
                  <span class="kv-row__label">Pemohon</span>
                  <span class="kv-row__val">${escapeHtml(item.requester_short)}</span>
                </div>
                <div class="kv-row">
                  <span class="kv-row__label">Atribut (jenis)</span>
                  <span class="kv-row__val">${escapeHtml(item.requested_fields)}</span>
                </div>
                <div class="kv-row">
                  <span class="kv-row__label">Keputusan</span>
                  <span class="kv-row__val kv-row__val--green">${escapeHtml(item.status)}</span>
                </div>
                <div class="kv-row">
                  <span class="kv-row__label">Masa izin</span>
                  <span class="kv-row__val">${escapeHtml(item.display_expires_short)}</span>
                </div>
              </div>
            `
          )
          .join('')}
      </div>
    `;
  }

  // Tab === 'Kepatuhan'
  return `
    <div class="screen-content">
      <p class="overline-role">AUDITOR SYARIAH  /  DESEMBER 2026</p>
      <h1 class="heading-serif">Laporan kepatuhan</h1>
      <p class="section-subtitle">Pemantauan prosedur privasi · Desember 2026.</p>

      <div class="surface-card">
        <h2 class="surface-card__title">Persetujuan sebelum akses</h2>
        <p class="helper-caption">Permintaan dan status keputusan</p>
        <p class="field-stack__value field-stack__value--green">${escapeHtml(aud.compliance.consent_before_access)}</p>
        <button type="button" class="btn btn--sekunder" data-action="switch-tab" data-tab="Riwayat Akses">Tinjau riwayat</button>
      </div>

      <div class="surface-card">
        <h2 class="surface-card__title">Kedaluwarsa izin</h2>
        <p class="helper-caption">AKS-019 · berakhir 05 Des 2026</p>
        <p class="field-stack__value field-stack__value--green">${escapeHtml(aud.compliance.consent_expiry)}</p>
        <button type="button" class="btn btn--sekunder" data-action="switch-tab" data-tab="Riwayat Akses">Tinjau riwayat</button>
      </div>

      <div class="surface-card">
        <h2 class="surface-card__title">Penghapusan atas permintaan</h2>
        <p class="helper-caption">Status pengajuan tanpa identitas</p>
        <p class="field-stack__value field-stack__value--green">${escapeHtml(aud.compliance.deletion_on_request)}</p>
      </div>

      <div class="soft-callout">
        <p class="soft-callout__title">Prinsip Digital Amanah &amp; Anti-Tajassus</p>
        <p class="soft-callout__desc">Sesuai QS. An-Nisa: 58 &amp; QS. Al-Hujurat: 12, seluruh pengawasan dilakukan tanpa pernah membuka plaintext identitas Muzakki.</p>
      </div>
    </div>
  `;
}

// ============================================================================
// 15 DIALOG / POPUP FIGMA (Mobile / Dialog dan notifikasi)
// ============================================================================
function renderDialogOverlay() {
  if (!state.dialog) return '';
  const { type, payload } = state.dialog;
  const aks = payload?.request || getPrimaryAks025();

  let title = '';
  let content = '';

  switch (type) {
    case 'Profil': {
      title = 'Edit profil';
      const d = state.draftProfile;
      content = `
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgNama">Nama lengkap</label>
          <input id="dlgNama" class="form-field__input" type="text" value="${escapeHtml(d.nama)}" data-bind="draftProfile.nama" />
        </div>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgSurel">Alamat surel</label>
          <input id="dlgSurel" class="form-field__input" type="email" value="${escapeHtml(d.surel)}" data-bind="draftProfile.surel" />
        </div>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgTelepon">Nomor telepon</label>
          <input id="dlgTelepon" class="form-field__input" type="text" value="${escapeHtml(d.telepon)}" data-bind="draftProfile.telepon" />
        </div>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgKota">Kota domisili</label>
          <input id="dlgKota" class="form-field__input" type="text" value="${escapeHtml(d.kota)}" data-bind="draftProfile.kota" />
        </div>
        <button type="button" class="btn btn--sekunder" data-action="profile-use-sample-phone">Gunakan nomor contoh baru</button>
        <button type="button" class="btn btn--utama" data-action="profile-save">Simpan perubahan</button>
      `;
      break;
    }

    case 'Detail': {
      title = 'Detail kontribusi';
      const trx = payload?.trx || {
        reference_code: 'TRX-0042',
        category: 'Zakat',
        amount: 850000,
        display_date_full: '07 Desember 2026 · 16.40 WIB',
        status: 'Diterima',
        payment_method: 'Transfer bank',
      };
      content = `
        <div class="field-stack">
          <span class="field-stack__label">Referensi</span>
          <span class="field-stack__value">${escapeHtml(trx.reference_code)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Jenis kontribusi</span>
          <span class="field-stack__value">${escapeHtml(trx.category)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Jumlah</span>
          <span class="field-stack__value field-stack__value--green">${escapeHtml(formatRupiah(trx.amount))}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Tanggal</span>
          <span class="field-stack__value">${escapeHtml(trx.display_date_full || trx.display_date_short)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Status</span>
          <span class="field-stack__value">${escapeHtml(trx.status === 'Berhasil' ? 'Diterima' : trx.status)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Metode</span>
          <span class="field-stack__value">${escapeHtml(trx.payment_method || 'Transfer bank')}</span>
        </div>
      `;
      break;
    }

    case 'Akses': {
      title = 'Tinjau permintaan';
      content = `
        <p class="section-subtitle">${escapeHtml(aks.request_code)} · ${escapeHtml(aks.admin_role_label || 'Admin Verifikasi')}</p>
        <div class="field-stack">
          <span class="field-stack__label">Tujuan</span>
          <span class="field-stack__value">${escapeHtml(aks.purpose)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Atribut</span>
          <span class="field-stack__value">${escapeHtml(aks.requested_fields)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Berlaku hingga</span>
          <span class="field-stack__value">${escapeHtml(aks.display_expires_full || aks.display_expires_short)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Status</span>
          <span class="field-stack__value field-stack__value--green">${escapeHtml(aks.status)}</span>
        </div>
        <div class="soft-callout soft-callout--compact">
          <p class="soft-callout__title">Keputusan untuk permintaan ini</p>
          <p class="soft-callout__desc">Hanya status Menunggu yang dapat disetujui atau ditolak. Anda dapat mencabut izin dari menu Privasi.</p>
        </div>
        <button type="button" class="btn ${aks.status === 'Menunggu' ? 'btn--utama' : 'btn--nonaktif'}" data-action="decide-access" data-decision="Disetujui" data-code="${escapeHtml(aks.request_code)}">Setujui akses</button>
        <button type="button" class="btn btn--sekunder" data-action="decide-access" data-decision="Ditolak" data-code="${escapeHtml(aks.request_code)}">Tolak permintaan</button>
      `;
      break;
    }

    case 'Privasi': {
      title = 'Cabut persetujuan';
      content = `
        <p class="section-subtitle">${escapeHtml(aks.request_code)} · ${escapeHtml(aks.admin_role_label || 'Admin Verifikasi')}</p>
        <div class="soft-callout soft-callout--compact">
          <p class="soft-callout__title">Akses yang disetujui akan dihentikan</p>
          <p class="soft-callout__desc">Pencabutan hanya berlaku jika status izin saat ini Disetujui. Keputusan tetap tercatat dalam riwayat akses.</p>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Izin saat ini</span>
          <span class="field-stack__value field-stack__value--green">${escapeHtml(aks.status)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Atribut</span>
          <span class="field-stack__value">${escapeHtml(aks.requested_fields)}</span>
        </div>
        <button type="button" class="btn ${aks.status === 'Disetujui' ? 'btn--utama' : 'btn--nonaktif'}" data-action="revoke-access" data-code="${escapeHtml(aks.request_code)}">Konfirmasi pencabutan</button>
      `;
      break;
    }

    case 'Ekspor': {
      title = 'Ekspor data pribadi';
      const p = state.muzakkiProfile;
      content = `
        <p class="section-subtitle">Pratinjau salinan simulasi.</p>
        <div class="field-stack">
          <span class="field-stack__label">Profil</span>
          <span class="field-stack__value">${escapeHtml(p.nama)} · ${escapeHtml(p.kode_akun)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Kontak</span>
          <span class="field-stack__value">${escapeHtml(p.telepon)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Riwayat kontribusi · data awal</span>
          <span class="field-stack__value">${escapeHtml(state.muzakkiTransactions.length)} transaksi · ${escapeHtml(formatRupiah(state.muzakkiTotal))}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Akses data</span>
          <span class="field-stack__value">${escapeHtml(aks.status)}</span>
        </div>
        <div class="soft-callout soft-callout--compact">
          <p class="soft-callout__title">Pratinjau saja</p>
          <p class="soft-callout__desc">Prototipe ini mendekripsi paket data secara lokal di perangkat Anda dan mencatat aktivitas pada log audit.</p>
        </div>
        <button type="button" class="btn btn--utama" data-action="export-prepare">Siapkan ekspor contoh</button>
      `;
      break;
    }

    case 'Hapus': {
      title = 'Ajukan penghapusan data';
      content = `
        <div class="soft-callout soft-callout--compact">
          <p class="soft-callout__title">Pengajuan tidak langsung menghapus akun</p>
          <p class="soft-callout__desc">Pengelola meninjau permintaan dan kewajiban retensi sebelum mengambil tindakan.</p>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Status permintaan</span>
          <span class="field-stack__value">${escapeHtml(state.privacyStatus.deletion_status)}</span>
        </div>
        <p class="helper-caption">Tinjau dampak sebelum mengirim permintaan. Salinan backup mengikuti siklus retensi 30 hari yang terdokumentasi.</p>
        <button type="button" class="btn btn--utama" data-action="delete-submit">Kirim permintaan</button>
      `;
      break;
    }

    case 'Tunaikan': {
      title = 'Tunaikan ZISWAF';
      const d = state.draftMuzakkiTrx;
      const ownCode = state.user?.account_code || 'MZ-024';
      content = `
        <p class="section-subtitle">Salurkan kontribusi ZISWAF dari akun Anda (${escapeHtml(ownCode)}). Identitas pribadi tetap terenkripsi dan tidak dibuka ke Admin Keuangan.</p>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgMzTrxCat">Jenis dana ZISWAF</label>
          <input id="dlgMzTrxCat" class="form-field__input" type="text" value="${escapeHtml(d.category)}" readonly />
        </div>
        <div class="filter-pills" role="group" aria-label="Pilih kategori ZISWAF">
          ${['Zakat', 'Infak', 'Sedekah', 'Wakaf']
            .map(
              (cat) => `
                <button
                  type="button"
                  class="chip-btn ${d.category === cat ? 'chip-btn--active' : ''}"
                  data-action="set-muzakki-trx-cat"
                  data-cat="${cat}"
                >
                  ${cat}
                </button>
              `
            )
            .join('')}
        </div>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgMzTrxAmt">Nominal kontribusi</label>
          <input id="dlgMzTrxAmt" class="form-field__input" type="text" value="${escapeHtml(d.amount)}" placeholder="Contoh: Rp 250.000" data-bind="draftMuzakkiTrx.amount" />
        </div>
        <div class="filter-pills" role="group" aria-label="Pilihan nominal cepat">
          ${['Rp 100.000', 'Rp 250.000', 'Rp 500.000', 'Rp 1.000.000']
            .map(
              (preset) => `
                <button
                  type="button"
                  class="chip-btn ${d.amount === preset ? 'chip-btn--active' : ''}"
                  data-action="set-muzakki-trx-amount"
                  data-amount="${preset}"
                >
                  ${preset}
                </button>
              `
            )
            .join('')}
        </div>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgMzTrxMethod">Metode pembayaran</label>
          <select id="dlgMzTrxMethod" class="form-field__input" data-bind="draftMuzakkiTrx.payment_method">
            ${['QRIS', 'Transfer bank', 'Virtual Account Syariah', 'Dompet Digital']
              .map(
                (m) =>
                  `<option value="${m}" ${d.payment_method === m ? 'selected' : ''}>${m}</option>`
              )
              .join('')}
          </select>
        </div>
        <div class="soft-callout soft-callout--compact">
          <p class="soft-callout__title">Privasi Digital Amanah</p>
          <p class="soft-callout__desc">Laporan keuangan lembaga hanya menerima kode pseudonim ${escapeHtml(ownCode)}, kategori, dan nominal tanpa nama, surel, atau nomor telepon Anda.</p>
        </div>
        <button type="button" class="btn btn--utama" data-action="submit-muzakki-contribute">Bayar &amp; catat kontribusi</button>
      `;
      break;
    }

    case 'Tambah': {
      title = 'Tambah transaksi';
      const d = state.draftAddTrx;
      content = `
        <p class="section-subtitle">Catat transaksi menggunakan contoh data dan kode Muzakki.</p>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgTrxCat">Jenis kontribusi</label>
          <input id="dlgTrxCat" class="form-field__input" type="text" value="${escapeHtml(d.category)}" data-bind="draftAddTrx.category" readonly />
        </div>
        <div class="filter-pills">
          ${['Zakat', 'Infak', 'Sedekah', 'Wakaf']
            .map(
              (cat) => `
                <button
                  type="button"
                  class="chip-btn ${d.category === cat ? 'chip-btn--active' : ''}"
                  data-action="set-add-trx-cat"
                  data-cat="${cat}"
                >
                  ${cat}
                </button>
              `
            )
            .join('')}
        </div>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgTrxAcc">Kode akun</label>
          <input id="dlgTrxAcc" class="form-field__input" type="text" value="${escapeHtml(d.account_code)}" data-bind="draftAddTrx.account_code" />
        </div>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgTrxAmt">Nominal</label>
          <input id="dlgTrxAmt" class="form-field__input" type="text" value="${escapeHtml(d.amount)}" data-bind="draftAddTrx.amount" />
        </div>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgTrxDate">Tanggal</label>
          <input id="dlgTrxDate" class="form-field__input" type="text" value="${escapeHtml(d.date_label)}" data-bind="draftAddTrx.date_label" />
        </div>
        <button type="button" class="btn btn--utama" data-action="add-trx-save">Simpan transaksi</button>
        <button type="button" class="btn btn--sekunder" data-action="add-trx-simulate-fail">Simulasikan gagal simpan</button>
      `;
      break;
    }

    case 'Kelola': {
      title = 'Kelola transaksi';
      const d = state.draftEditTrx;
      content = `
        <p class="section-subtitle">${escapeHtml(d.reference_code)} · Identitas dibatasi pada kode akun.</p>
        <div class="field-stack">
          <span class="field-stack__label">Jenis</span>
          <span class="field-stack__value">${escapeHtml(d.category)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Nominal</span>
          <span class="field-stack__value">${escapeHtml(d.amount)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Kode akun</span>
          <span class="field-stack__value">${escapeHtml(d.account_code)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Status</span>
          <span class="field-stack__value">${escapeHtml(d.status)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Tanggal</span>
          <span class="field-stack__value">${escapeHtml(d.display_date_short)}</span>
        </div>
        <button type="button" class="btn btn--utama" data-action="open-dialog" data-dialog="Edit">Edit transaksi</button>
        <button type="button" class="btn btn--sekunder" data-action="mark-trx-review">Tandai perlu ditinjau</button>
      `;
      break;
    }

    case 'Edit': {
      title = 'Edit transaksi';
      const d = state.draftEditTrx;
      content = `
        <p class="section-subtitle">${escapeHtml(d.reference_code)} · Uji pembaruan nominal dengan data contoh.</p>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgEditCat">Jenis dana</label>
          <input id="dlgEditCat" class="form-field__input" type="text" value="${escapeHtml(d.category)}" data-bind="draftEditTrx.category" />
        </div>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgEditAcc">Kode akun</label>
          <input id="dlgEditAcc" class="form-field__input" type="text" value="${escapeHtml(d.account_code)}" readonly />
        </div>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgEditAmt">Nominal</label>
          <input id="dlgEditAmt" class="form-field__input" type="text" value="${escapeHtml(d.amount)}" data-bind="draftEditTrx.amount" />
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Status</span>
          <span class="field-stack__value">${escapeHtml(d.status)}</span>
        </div>
        <button type="button" class="btn btn--sekunder" data-action="edit-trx-preset">Gunakan nominal Rp 875.000</button>
        <button type="button" class="btn btn--utama" data-action="edit-trx-save">Simpan perubahan</button>
        <button type="button" class="btn btn--sekunder" data-action="open-dialog" data-dialog="Kelola">Batal edit</button>
      `;
      break;
    }

    case 'Verifikasi': {
      title = 'Detail permintaan';
      content = `
        <p class="section-subtitle">${escapeHtml(aks.request_code)} · ${escapeHtml(aks.account_code)}</p>
        <div class="field-stack">
          <span class="field-stack__label">Atribut yang diminta</span>
          <span class="field-stack__value">${escapeHtml(aks.requested_fields)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Tujuan</span>
          <span class="field-stack__value">${escapeHtml(aks.purpose)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Berlaku hingga</span>
          <span class="field-stack__value">${escapeHtml(aks.display_expires_full || aks.display_expires_short)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Status</span>
          <span class="field-stack__value field-stack__value--green">${escapeHtml(aks.status)}</span>
        </div>
        <div class="soft-callout soft-callout--compact">
          <p class="soft-callout__title">Atribut terkunci tanpa izin</p>
          <p class="soft-callout__desc">Hanya status Disetujui yang dapat membuka atribut. Dicabut, Ditolak, dan Kedaluwarsa tidak memberikan akses.</p>
        </div>
        <button type="button" class="btn btn--utama" data-action="open-permitted-attribute" data-code="${escapeHtml(aks.request_code)}">Buka atribut dengan izin</button>
      `;
      break;
    }

    case 'Atribut': {
      title = 'Atribut dengan izin aktif';
      const attrInfo = state.decryptedVerificationAttr || {
        request_code: aks.request_code,
        field: aks.requested_fields,
        value: '0812 3456 7024',
        purpose: aks.purpose,
        expires: aks.display_expires_full || '15 Des 2026 · 17.00 WIB',
      };
      content = `
        <p class="section-subtitle">${escapeHtml(attrInfo.request_code)} · Cakupan terbatas pada satu atribut.</p>
        <div class="field-stack">
          <span class="field-stack__label">${escapeHtml(attrInfo.field)}</span>
          <span class="field-stack__value">${escapeHtml(attrInfo.value)}</span>
        </div>
        <div class="field-stack">
          <span class="field-stack__label">Berlaku hingga</span>
          <span class="field-stack__value">${escapeHtml(attrInfo.expires)}</span>
        </div>
        <div class="soft-callout soft-callout--compact">
          <p class="soft-callout__title">Batas penggunaan</p>
          <p class="soft-callout__desc">Gunakan atribut ini hanya untuk ${escapeHtml(attrInfo.purpose.toLowerCase())}.</p>
        </div>
        <button type="button" class="btn btn--sekunder" data-action="open-verifikasi-detail" data-code="${escapeHtml(attrInfo.request_code)}">Kembali ke detail</button>
      `;
      break;
    }

    case 'Permintaan': {
      title = 'Buat permintaan akses';
      const d = state.draftAccessReq;
      content = `
        <p class="section-subtitle">${escapeHtml(d.account_code)} · Formulir contoh verifikasi kontribusi.</p>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgReqAcc">Kode akun</label>
          <input id="dlgReqAcc" class="form-field__input" type="text" value="${escapeHtml(d.account_code)}" data-bind="draftAccessReq.account_code" readonly />
        </div>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgReqField">Atribut yang diminta</label>
          <select id="dlgReqField" class="form-field__input" data-bind="draftAccessReq.requested_fields">
            ${['Nomor telepon', 'Alamat surel', 'Kota domisili', 'Nama lengkap']
              .map(
                (opt) =>
                  `<option value="${opt}" ${d.requested_fields === opt ? 'selected' : ''}>${opt}</option>`
              )
              .join('')}
          </select>
        </div>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgReqPurpose">Tujuan</label>
          <input id="dlgReqPurpose" class="form-field__input" type="text" value="${escapeHtml(d.purpose)}" data-bind="draftAccessReq.purpose" />
        </div>
        <div class="form-field form-field--dialog">
          <label class="form-field__label" for="dlgReqExp">Kedaluwarsa</label>
          <input id="dlgReqExp" class="form-field__input" type="text" value="${escapeHtml(d.expires_label)}" data-bind="draftAccessReq.expires_label" />
        </div>
        <div class="soft-callout soft-callout--compact">
          <p class="soft-callout__title">Menunggu keputusan Muzakki</p>
          <p class="soft-callout__desc">Pengiriman tidak membuka atribut. Buka akun demo Muzakki untuk meninjau ${escapeHtml(d.account_code === 'MZ-024' ? 'AKS-025' : 'permintaan')}.</p>
        </div>
        <button type="button" class="btn btn--utama" data-action="submit-access-request">Ajukan permintaan</button>
      `;
      break;
    }

    case 'Berhasil': {
      title = state.notificationTitle || 'Perubahan tersimpan';
      content = `
        <div>${renderStatusBadge('Berhasil')}</div>
        <p class="section-subtitle section-subtitle--ink">${escapeHtml(state.notificationBody)}</p>
        <div class="soft-callout soft-callout--compact">
          <p class="soft-callout__title">Simulasi Amanah</p>
          <p class="soft-callout__desc">Seluruh operasi dicatat pada log audit metadata tanpa membuka plaintext identitas ke pihak yang tidak berwenang.</p>
        </div>
      `;
      break;
    }

    case 'Gagal': {
      title = 'Transaksi gagal disimpan';
      const errMsg =
        payload?.error ||
        'Penyimpanan gagal dalam simulasi. Data transaksi belum ditambahkan. Coba lagi dengan data contoh.';
      const returnDlg = payload?.returnDialog || 'Tambah';
      content = `
        <div>${renderStatusBadge('Gagal')}</div>
        <p class="section-subtitle">${escapeHtml(errMsg)}</p>
        <button type="button" class="btn btn--utama" data-action="open-dialog" data-dialog="${escapeHtml(returnDlg)}">Kembali ke formulir</button>
      `;
      break;
    }

    case 'Izin terkunci': {
      title = 'Atribut tetap terkunci';
      const lockedStatus = payload?.current_status || aks.status || 'Menunggu';
      content = `
        <div>${renderStatusBadge(lockedStatus === 'Menunggu' ? 'Dicabut' : lockedStatus)}</div>
        <div class="field-stack">
          <span class="field-stack__label">Status saat ini</span>
          <span class="field-stack__value field-stack__value--green">${escapeHtml(lockedStatus)}</span>
        </div>
        <div class="soft-callout soft-callout--compact">
          <p class="soft-callout__title">Tidak ada data pribadi dibuka</p>
          <p class="soft-callout__desc">Akses hanya tersedia dengan persetujuan aktif. Untuk keputusan Muzakki, masuk menggunakan akun demo Muzakki.</p>
        </div>
        <button type="button" class="btn btn--sekunder" data-action="open-verifikasi-detail" data-code="${escapeHtml(aks.request_code)}">Kembali ke rincian</button>
      `;
      break;
    }
  }

  return `
    <div class="dialog-backdrop" role="dialog" aria-modal="true" aria-label="${escapeHtml(title)}">
      <div class="dialog-card">
        <div class="dialog-card__scroll">
          <p class="dialog-brand">ZISWAF DIGITAL AMANAH</p>
          <h2 class="dialog-title">${escapeHtml(title)}</h2>
          ${content}
        </div>
        <div class="dialog-footer">
          <button type="button" class="btn btn--sekunder" data-action="close-dialog">Tutup</button>
        </div>
      </div>
    </div>
  `;
}

// ============================================================================
// PANEL PENDAMPING DESKTOP: BUKTI KRIPTOGRAFI ZERO-KNOWLEDGE & SYARIAH
// ============================================================================
function canInspectCrypto() {
  return Boolean(
    state.user && ['MUZAKKI', 'AUDITOR_SYARIAH'].includes(state.user.role_id)
  );
}

function canResetSimulation() {
  return Boolean(
    state.serverConfig.demo_mode_enabled &&
      state.user &&
      ['ADMIN_KEUANGAN', 'ADMIN_VERIFIKASI', 'AUDITOR_SYARIAH'].includes(state.user.role_id)
  );
}

function updateUtilityToolbarVisibility() {
  const btnInspector = document.getElementById('btnToggleInspector');
  const btnReset = document.getElementById('btnResetDemo');
  const allowInspect = canInspectCrypto();
  const allowReset = canResetSimulation();

  if (btnInspector) {
    btnInspector.classList.toggle('hidden', !allowInspect);
  }
  if (btnReset) {
    btnReset.classList.toggle('hidden', !allowReset);
  }
  if (!allowInspect) {
    state.inspectorOpen = false;
    state.cryptoProof = null;
  }
}

function renderInspectorPanel() {
  updateUtilityToolbarVisibility();
  const drawer = document.getElementById('inspectorDrawer');
  const container = document.getElementById('inspectorContent');
  if (!drawer || !container) return;

  if (!state.inspectorOpen || !canInspectCrypto()) {
    drawer.classList.add('hidden');
    return;
  }

  drawer.classList.remove('hidden');
  const mzKey = state.deviceKeys.MUZAKKI;
  const verKey = state.deviceKeys.ADMIN_VERIFIKASI;
  const proof = state.cryptoProof;

  container.innerHTML = `
    <div>
      <span class="inspector-badge">PRIVACY BY DESIGN • ZERO-KNOWLEDGE</span>
    </div>
    <h2 class="inspector-title">Inspeksi Kriptografi &amp; Amanah Data</h2>
    <p class="helper-caption">
      Akses terotorisasi RBAC (${escapeHtml(state.user?.role_label || '-')} · ${escapeHtml(state.user?.account_code || '-')}). Menampilkan bukti eksekusi Web Crypto API &amp; penyimpanan terpisah sesuai Proposal Bab 4, 7, &amp; 8.
    </p>

    <div class="inspector-box">
      <p class="inspector-box__head">Mesin Basis Data (Lapisan Penyimpanan)</p>
      <div class="inspector-code">
        Status DB: ${escapeHtml(proof?.storage_engine || 'Memeriksa koneksi...')}<br/>
        Role DB: ${escapeHtml(proof?.db_role_security?.db_user || 'ziswaf_app')} (SUPERUSER: ${escapeHtml(String(proof?.db_role_security?.rolsuper ?? false))}, BYPASSRLS: ${escapeHtml(String(proof?.db_role_security?.rolbypassrls ?? false))})<br/>
        Skema: PostgreSQL 9 Tabel (UNIQUE request_id pada data_consent &amp; Transaksi Atomik ACID)
      </div>
    </div>

    <div class="inspector-box">
      <p class="inspector-box__head">Penyimpanan Kunci Aman (SEC-03 • IndexedDB)</p>
      <p class="helper-caption">Private key dibuat dengan extractable: false dan disimpan sebagai objek CryptoKey di IndexedDB (tidak pernah masuk ke localStorage atau server).</p>
      <div class="inspector-code">
        Mekanisme: ${escapeHtml(mzKey?.storageBackend || 'IndexedDB Non-Extractable CryptoKey')}<br/>
        PrivateKey Extractable: ${escapeHtml(String(mzKey?.privateKeyExtractable ?? false))}<br/>
        Muzakki PubKey FP: ${escapeHtml(mzKey ? mzKey.fingerprint : 'Belum diinisialisasi')}<br/>
        Verifikasi PubKey FP: ${escapeHtml(verKey ? verKey.fingerprint : 'Belum diinisialisasi')}
      </div>
    </div>

    <div class="inspector-box">
      <p class="inspector-box__head">Tabel personal_info di Server (AES-256-GCM)</p>
      ${
        proof?.personal_info_row
          ? `
            <div class="inspector-code">
              Akun: ${escapeHtml(proof.personal_info_row.account_code)} (${proof.personal_info_row.is_live_webcrypto ? 'Live WebCrypto' : 'Seed Ciphertext'})<br/>
              Nonce (96-bit): ${escapeHtml(proof.personal_info_row.nonce_b64)}<br/>
              Auth Tag (128-bit): ${escapeHtml(proof.personal_info_row.auth_tag_b64)}<br/>
              Ciphertext: ${escapeHtml(proof.personal_info_row.encrypted_payload_preview)}<br/>
              Wrapped AES Key: ${escapeHtml(proof.personal_info_row.wrapped_aes_key_preview)}
            </div>
          `
          : `<p class="helper-caption">Memuat status tabel personal_info...</p>`
      }
    </div>

    <div class="inspector-box">
      <p class="inspector-box__head">Relay Consent AKS-025 &amp; Audit Anti-Tajassus</p>
      ${
        proof?.aks025_relay
          ? `
            <div class="inspector-code">
              Kasus: ${escapeHtml(proof.aks025_relay.request_code)} (${escapeHtml(proof.aks025_relay.status)})<br/>
              Atribut: ${escapeHtml(proof.aks025_relay.requested_fields)}<br/>
              Relay Ciphertext: ${escapeHtml(proof.aks025_relay.relayed_ciphertext_preview || 'Terkunci / Kosong')}<br/>
              Log Terbaru: ${escapeHtml(proof.latest_audit_log ? proof.latest_audit_log.display_ref + ' (' + proof.latest_audit_log.action + ')' : '-')}<br/>
              Plaintext PII di Server/Log: TIDAK ADA
            </div>
          `
          : ''
      }
    </div>

    <div class="inspector-box">
      <p class="inspector-box__head">Landasan Syariat &amp; Maqashid Syariah</p>
      <p class="helper-caption">
        • <strong>QS. An-Nisa [4]: 58</strong> — Data pribadi Muzakki dikelola sebagai amanah sesuai kewenangan.<br/>
        • <strong>QS. Al-Hujurat [49]: 12</strong> — Larangan <em>tajassus</em>: cegah pengumpulan/akses atribut tanpa tujuan sah.<br/>
        • <strong>Maqashid Syariah</strong> — <em>Hifz al-Nafs</em> (rasa aman), <em>Hifz al-’Irdh</em> (kehormatan/privasi), &amp; <em>Hifz al-Mal</em> (akuntabilitas dana ZISWAF).
      </p>
    </div>
  `;
}

// ============================================================================
// RENDER UTAMA
// ============================================================================
function renderApp() {
  const root = document.getElementById('appRoot');
  if (!root) return;

  if (!state.user) {
    root.innerHTML = renderPortalScreen() + renderDialogOverlay();
    renderInspectorPanel();
    return;
  }

  let mainContent = '';
  if (state.user.role_id === 'MUZAKKI') {
    mainContent = renderMuzakkiContent();
  } else if (state.user.role_id === 'ADMIN_KEUANGAN') {
    mainContent = renderKeuanganContent();
  } else if (state.user.role_id === 'ADMIN_VERIFIKASI') {
    mainContent = renderVerifikasiContent();
  } else if (state.user.role_id === 'AUDITOR_SYARIAH') {
    mainContent = renderAuditorContent();
  }

  root.innerHTML = `
    ${renderAppHeader(state.user.role_label)}
    <div class="scroll-area">
      ${mainContent}
    </div>
    ${renderBottomNav(state.user.role_id, state.activeTab)}
    ${renderDialogOverlay()}
  `;

  renderInspectorPanel();
}

// ============================================================================
// SINKRONISASI DATA & KRIPTOGRAFI SISI KLIEN
// ============================================================================
async function initializeClientKeyrings() {
  // Siapkan pasangan kunci perangkat lokal untuk Muzakki & Admin Verifikasi di peramban
  state.deviceKeys.MUZAKKI = await ensureDeviceKeyPair('MUZAKKI_MZ024');
  state.deviceKeys.ADMIN_VERIFIKASI = await ensureDeviceKeyPair('ADMIN_VERIFIKASI_01');
}

async function refreshCryptoProof() {
  if (!canInspectCrypto()) {
    state.cryptoProof = null;
    return;
  }
  const res = await apiRequest('/api/crypto/inspect');
  if (res.ok && res.data.zero_knowledge_proof) {
    state.cryptoProof = res.data.zero_knowledge_proof;
  }
}

async function syncRoleData() {
  if (!state.user) {
    state.cryptoProof = null;
    renderApp();
    return;
  }

  const role = state.user.role_id;

  if (role === 'MUZAKKI') {
    const mzKey = state.deviceKeys.MUZAKKI;
    if (mzKey) {
      await apiRequest('/api/users/public-key', {
        method: 'PUT',
        body: { public_key: mzKey.publicJwkString },
      });
    }

    // Ambil ciphertext personal_info dari backend, dekripsi lokal di perangkat Muzakki
    const profRes = await apiRequest('/api/profile/encrypted');
    if (profRes.ok && profRes.data.personal_info && mzKey) {
      const info = profRes.data.personal_info;
      if (info.is_bootstrap_synthetic) {
        // Enkripsi profil awal dengan kunci asli Web Crypto perangkat & unggah ciphertext ke server (tanpa melewati audit — AUD-01)
        const realEnvelope = await encryptPayloadForPublicKey(state.muzakkiProfile, mzKey.publicKey);
        await apiRequest('/api/profile/encrypted', {
          method: 'PUT',
          body: realEnvelope,
        });
      } else {
        try {
          const decrypted = await decryptEnvelopeWithPrivateKey(info, mzKey.privateKey);
          state.muzakkiProfile = {
            ...DEFAULT_MUZAKKI_PROFILE,
            ...decrypted,
            kode_akun: state.user.account_code || 'MZ-024',
          };
        } catch {
          const realEnvelope = await encryptPayloadForPublicKey(state.muzakkiProfile, mzKey.publicKey);
          await apiRequest('/api/profile/encrypted', {
            method: 'PUT',
            body: realEnvelope,
          });
        }
      }
    }

    const [trxRes, reqRes, privRes] = await Promise.all([
      apiRequest('/api/transactions'),
      apiRequest('/api/access-requests'),
      apiRequest('/api/privacy/status'),
    ]);

    if (trxRes.ok) {
      state.muzakkiTransactions = trxRes.data.transactions || [];
      state.muzakkiTotal = trxRes.data.total_amount ?? 1250000;
      state.muzakkiComposition = trxRes.data.composition || state.muzakkiComposition;
    }
    if (reqRes.ok) {
      state.accessRequests = reqRes.data.requests || [];
    }
    if (privRes.ok) {
      state.privacyStatus = {
        deletion_status: privRes.data.deletion_status || 'Belum diajukan',
        deletion_retention_note: privRes.data.deletion_retention_note || null,
        export_status: privRes.data.export_status || 'Siap ditinjau',
      };
    }
  } else if (role === 'ADMIN_KEUANGAN') {
    const trxRes = await apiRequest('/api/transactions');
    if (trxRes.ok) {
      state.keuanganTransactions = trxRes.data.transactions || [];
      state.keuanganAggregates = trxRes.data.aggregates || state.keuanganAggregates;
    }
  } else if (role === 'ADMIN_VERIFIKASI') {
    const verKey = state.deviceKeys.ADMIN_VERIFIKASI;
    if (verKey) {
      await apiRequest('/api/users/public-key', {
        method: 'PUT',
        body: { public_key: verKey.publicJwkString },
      });
    }
    const [maskedRes, reqRes] = await Promise.all([
      apiRequest('/api/muzakki/masked'),
      apiRequest('/api/access-requests'),
    ]);
    if (maskedRes.ok) {
      state.verifikasiMaskedAccounts = maskedRes.data.accounts || [];
    }
    if (reqRes.ok) {
      state.accessRequests = reqRes.data.requests || [];
    }
  } else if (role === 'AUDITOR_SYARIAH') {
    const audRes = await apiRequest('/api/audit/overview');
    if (audRes.ok) {
      state.auditData = {
        aks025_status: audRes.data.aks025_status,
        log_count: audRes.data.log_count,
        control_count: audRes.data.control_count,
        logs: audRes.data.logs || [],
        access_history: audRes.data.access_history || [],
        compliance: audRes.data.compliance || state.auditData.compliance,
      };
    }
  }

  await refreshCryptoProof();
  renderApp();
}

// ============================================================================
// AKSI INTERAKTIF PENGGUNA
// ============================================================================
async function handleAction(action, btn) {
  switch (action) {
    case 'portal-mode': {
      state.portalMode = btn.dataset.mode || 'Masuk';
      state.portalForm.infoNotice = '';
      renderApp();
      break;
    }

    case 'login-simulate-fail': {
      const res = await apiRequest('/api/auth/login', {
        method: 'POST',
        body: { email: state.portalForm.loginEmail, simulateFailure: true },
      });
      state.portalForm.errorMsg =
        res.data?.error || 'Surel atau kata sandi tidak sesuai. Coba lagi dengan akun contoh.';
      state.portalForm.infoNotice = '';
      state.portalMode = 'Gagal';
      renderApp();
      break;
    }

    case 'login-submit': {
      const res = await apiRequest('/api/auth/login', {
        method: 'POST',
        body: {
          email: state.portalForm.loginEmail,
          password: state.portalForm.loginPassword,
        },
      });
      if (!res.ok) {
        state.portalForm.errorMsg =
          res.data?.error || 'Surel atau kata sandi tidak sesuai. Coba lagi dengan akun contoh.';
        state.portalForm.infoNotice = '';
        state.portalMode = 'Gagal';
        renderApp();
        return;
      }
      state.portalForm.loginPassword = '';
      state.portalForm.infoNotice = '';
      setSessionToken(res.data.token);
      state.user = res.data.user;
      state.activeTab = 'Ringkasan';
      state.dialog = null;
      await syncRoleData();
      break;
    }

    case 'demo-login': {
      const demoRole = btn.dataset.role;
      const roleEmailMap = {
        MUZAKKI: { email: 'muzakki@contoh.id', label: 'Muzakki' },
        ADMIN_KEUANGAN: { email: 'keuangan@amanah.id', label: 'Admin Keuangan' },
        ADMIN_VERIFIKASI: { email: 'verifikasi@amanah.id', label: 'Admin Verifikasi' },
        AUDITOR_SYARIAH: { email: 'auditor@amanah.id', label: 'Auditor Syariah' },
      };
      const chosen = roleEmailMap[demoRole];
      if (!chosen) break;

      if (state.serverConfig.passwordless_demo_login_enabled) {
        const res = await apiRequest('/api/auth/login', {
          method: 'POST',
          body: { demoRole },
        });
        if (res.ok) {
          setSessionToken(res.data.token);
          state.user = res.data.user;
          state.activeTab = 'Ringkasan';
          state.dialog = null;
          await syncRoleData();
          break;
        }
      }

      // AUTH-01: Mode standar mewajibkan kata sandi akun (tidak melewati verifikasi kata sandi)
      state.portalForm.loginEmail = chosen.email;
      if (state.portalForm.loginPassword) {
        await handleAction('login-submit', btn);
      } else {
        state.portalMode = 'Masuk';
        state.portalForm.infoNotice = `Surel ${chosen.label} (${chosen.email}) telah dipilih. Masukkan kata sandi akun lalu tekan Masuk.`;
        renderApp();
        const pwdEl = document.getElementById('inputLoginPassword');
        if (pwdEl) pwdEl.focus();
      }
      break;
    }

    case 'register-submit': {
      const mzKey = state.deviceKeys.MUZAKKI;
      const profilePayload = {
        nama: state.portalForm.regName.trim() || 'Nadia Rahma',
        surel: state.portalForm.regEmail.trim() || 'muzakki@contoh.id',
        telepon: '0812 3456 7024',
        kota: 'Bandung',
      };
      const encryptedProfile = mzKey
        ? await encryptPayloadForPublicKey(profilePayload, mzKey.publicKey)
        : null;

      const res = await apiRequest('/api/auth/register', {
        method: 'POST',
        body: {
          email: profilePayload.surel,
          password: state.portalForm.regPassword,
          public_key: mzKey ? mzKey.publicJwkString : null,
          encrypted_profile: encryptedProfile,
        },
      });

      if (!res.ok) {
        state.portalForm.errorMsg = res.data?.error || 'Pendaftaran gagal divalidasi.';
        state.portalMode = 'Gagal';
        renderApp();
        return;
      }

      state.portalForm.regPassword = '';
      state.portalForm.loginEmail = profilePayload.surel;
      state.portalMode = 'Terdaftar';
      renderApp();
      break;
    }

    case 'logout': {
      await apiRequest('/api/auth/logout', { method: 'POST' });
      setSessionToken(null);
      state.user = null;
      state.inspectorOpen = false;
      state.cryptoProof = null;
      state.portalMode = 'Masuk';
      state.portalForm.infoNotice = '';
      state.dialog = null;
      renderApp();
      break;
    }

    case 'switch-tab': {
      state.activeTab = btn.dataset.tab || 'Ringkasan';
      renderApp();
      break;
    }

    case 'filter-muzakki-cat': {
      state.muzakkiCategoryFilter = btn.dataset.cat || '';
      renderApp();
      break;
    }

    case 'filter-keuangan-cat': {
      state.keuanganCategoryFilter = btn.dataset.cat || '';
      renderApp();
      break;
    }

    case 'keuangan-search': {
      state.activeTab = 'Pencarian';
      renderApp();
      break;
    }

    case 'keuangan-show-all': {
      state.activeTab = 'Transaksi';
      state.keuanganCategoryFilter = '';
      renderApp();
      break;
    }

    case 'open-dialog': {
      const dlg = btn.dataset.dialog;
      if (dlg === 'Profil') {
        state.draftProfile = { ...state.muzakkiProfile };
      } else if (dlg === 'Tambah') {
        state.draftAddTrx = {
          category: 'Zakat',
          account_code: 'MZ-024',
          amount: 'Rp 500.000',
          date_label: '08 Desember 2026',
        };
      }
      state.dialog = { type: dlg };
      renderApp();
      break;
    }

    case 'close-dialog': {
      state.dialog = null;
      renderApp();
      break;
    }

    case 'open-trx-detail': {
      const ref = btn.dataset.ref;
      const trx =
        state.muzakkiTransactions.find((t) => t.reference_code === ref) || {
          reference_code: 'TRX-0042',
          category: 'Zakat',
          amount: 850000,
          display_date_full: '07 Desember 2026 · 16.40 WIB',
          status: 'Diterima',
          payment_method: 'Transfer bank',
        };
      state.dialog = { type: 'Detail', payload: { trx } };
      renderApp();
      break;
    }

    case 'profile-use-sample-phone': {
      state.draftProfile.telepon =
        state.draftProfile.telepon === '0812 3456 7024'
          ? '0813 9876 5432'
          : '0812 3456 7024';
      renderApp();
      break;
    }

    case 'profile-save': {
      const mzKey = state.deviceKeys.MUZAKKI;
      const cleanProfile = {
        nama: state.draftProfile.nama.trim() || 'Nadia Rahma',
        kode_akun: state.muzakkiProfile.kode_akun || 'MZ-024',
        surel: state.draftProfile.surel.trim() || 'muzakki@contoh.id',
        telepon: state.draftProfile.telepon.trim() || '0812 3456 7024',
        kota: state.draftProfile.kota.trim() || 'Bandung',
      };
      const envelope = await encryptPayloadForPublicKey(cleanProfile, mzKey.publicKey);
      const res = await apiRequest('/api/profile/encrypted', {
        method: 'PUT',
        body: envelope,
      });
      if (res.ok) {
        state.muzakkiProfile = cleanProfile;
        state.notificationTitle = 'Perubahan tersimpan';
        state.notificationBody = 'Profil pribadi berhasil dienkripsi di perangkat (AES-256-GCM) dan disimpan sebagai ciphertext.';
        state.dialog = { type: 'Berhasil' };
        await syncRoleData();
      }
      break;
    }

    case 'decide-access': {
      const code = btn.dataset.code || 'AKS-025';
      const decision = btn.dataset.decision;
      const reqObj = state.accessRequests.find((r) => r.request_code === code) || getPrimaryAks025();

      if (reqObj.status !== 'Menunggu') {
        state.notificationTitle = 'Keputusan tidak dapat diubah';
        state.notificationBody = `Permintaan ${code} sudah berstatus ${reqObj.status}.`;
        state.dialog = { type: 'Berhasil' };
        renderApp();
        return;
      }

      let relayedEnvelope = null;
      if (decision === 'Disetujui') {
        // Ambil public key Admin Verifikasi dari server (atau keyring perangkat simulasi)
        const pubRes = await apiRequest('/api/users/verifier-public-key');
        const verifierJwkStr =
          pubRes.data?.public_key || state.deviceKeys.ADMIN_VERIFIKASI?.publicJwkString;
        const recipientPubKey = await importRecipientPublicKey(verifierJwkStr);

        // Hanya enkripsi SATU atribut yang diminta (Data Minimization & Anti-Tajassus)
        const fieldMap = {
          'Nomor telepon': state.muzakkiProfile.telepon,
          'Alamat surel': state.muzakkiProfile.surel,
          'Kota domisili': state.muzakkiProfile.kota,
          'Nama lengkap': state.muzakkiProfile.nama,
        };
        const singleAttrValue = fieldMap[reqObj.requested_fields] || state.muzakkiProfile.telepon;

        const enc = await encryptPayloadForPublicKey(
          {
            field: reqObj.requested_fields,
            value: singleAttrValue,
            purpose: reqObj.purpose,
          },
          recipientPubKey
        );

        relayedEnvelope = {
          ciphertext: enc.encrypted_payload,
          nonce: enc.nonce,
          auth_tag: enc.auth_tag,
          wrapped_key: enc.encrypted_session_key,
          mode: 'RSA-OAEP-2048+AES-256-GCM',
        };
      }

      const res = await apiRequest(`/api/access-requests/${encodeURIComponent(code)}/decide`, {
        method: 'POST',
        body: { decision, relayed_envelope: relayedEnvelope },
      });

      if (res.ok) {
        state.notificationTitle = 'Perubahan tersimpan';
        state.notificationBody =
          decision === 'Disetujui'
            ? `Akses ${code} (${reqObj.requested_fields}) disetujui dan dienkripsi khusus untuk kunci publik Admin Verifikasi.`
            : `Permintaan akses ${code} telah ditolak. Tidak ada atribut pribadi yang dibagikan.`;
        state.dialog = { type: 'Berhasil' };
        await syncRoleData();
      }
      break;
    }

    case 'revoke-access': {
      const code = btn.dataset.code || 'AKS-025';
      const reqObj = state.accessRequests.find((r) => r.request_code === code) || getPrimaryAks025();

      if (reqObj.status !== 'Disetujui') {
        state.notificationTitle = 'Tidak ada izin aktif';
        state.notificationBody = `Status ${code} saat ini adalah "${reqObj.status}". Pencabutan hanya berlaku untuk izin berstatus Disetujui.`;
        state.dialog = { type: 'Berhasil' };
        renderApp();
        return;
      }

      const res = await apiRequest(`/api/access-requests/${encodeURIComponent(code)}/revoke`, {
        method: 'POST',
      });
      if (res.ok) {
        state.notificationTitle = 'Perubahan tersimpan';
        state.notificationBody = `Persetujuan ${code} berhasil dicabut. Relay ciphertext dihapus dan akses berikutnya ditolak.`;
        state.dialog = { type: 'Berhasil' };
        await syncRoleData();
      }
      break;
    }

    case 'export-prepare': {
      const res = await apiRequest('/api/privacy/export', { method: 'POST' });
      if (res.ok) {
        state.notificationTitle = 'Perubahan tersimpan';
        state.notificationBody =
          'Salinan data pribadi Anda berhasil didekripsi secara lokal di perangkat dan aktivitas ekspor tercatat pada log audit.';
        state.dialog = { type: 'Berhasil' };
        await syncRoleData();
      }
      break;
    }

    case 'delete-submit': {
      const res = await apiRequest('/api/privacy/delete-request', { method: 'POST' });
      if (res.ok) {
        state.notificationTitle = 'Perubahan tersimpan';
        state.notificationBody =
          res.data.retention_note ||
          'Permintaan penghapusan berhasil diajukan dan seluruh izin akses aktif dinonaktifkan.';
        state.dialog = { type: 'Berhasil' };
        await syncRoleData();
      }
      break;
    }

    case 'open-muzakki-contribute': {
      state.dialog = { type: 'Tunaikan' };
      renderApp();
      break;
    }

    case 'set-muzakki-trx-cat': {
      state.draftMuzakkiTrx.category = btn.dataset.cat || 'Zakat';
      renderApp();
      break;
    }

    case 'set-muzakki-trx-amount': {
      state.draftMuzakkiTrx.amount = btn.dataset.amount || 'Rp 250.000';
      renderApp();
      break;
    }

    case 'submit-muzakki-contribute': {
      const res = await apiRequest('/api/muzakki/contributions', {
        method: 'POST',
        body: state.draftMuzakkiTrx,
      });
      if (!res.ok) {
        state.dialog = {
          type: 'Gagal',
          payload: { error: res.data?.error, returnDialog: 'Tunaikan' },
        };
        renderApp();
        return;
      }
      const trx = res.data.transaction;
      state.notificationTitle = 'Kontribusi berhasil dicatat';
      state.notificationBody = `Terima kasih, kontribusi ${trx.category} sebesar ${formatRupiah(trx.amount)} (${trx.reference_code} · ${trx.payment_method}) telah berhasil dicatat pada akun ${trx.account_code}.`;
      state.dialog = { type: 'Berhasil' };
      await syncRoleData();
      break;
    }

    case 'set-add-trx-cat': {
      state.draftAddTrx.category = btn.dataset.cat || 'Zakat';
      renderApp();
      break;
    }

    case 'add-trx-save': {
      const res = await apiRequest('/api/transactions', {
        method: 'POST',
        body: state.draftAddTrx,
      });
      if (!res.ok) {
        state.dialog = {
          type: 'Gagal',
          payload: { error: res.data?.error },
        };
        renderApp();
        return;
      }
      state.notificationTitle = 'Perubahan tersimpan';
      state.notificationBody = `Transaksi ${res.data.transaction.reference_code} (${res.data.transaction.category} · ${formatRupiah(res.data.transaction.amount)}) berhasil dicatat dengan kode akun ${res.data.transaction.account_code}.`;
      state.dialog = { type: 'Berhasil' };
      await syncRoleData();
      break;
    }

    case 'add-trx-simulate-fail': {
      const res = await apiRequest('/api/transactions', {
        method: 'POST',
        body: { simulateFailure: true },
      });
      state.dialog = {
        type: 'Gagal',
        payload: { error: res.data?.error },
      };
      await refreshCryptoProof();
      renderApp();
      break;
    }

    case 'open-kelola-trx': {
      const ref = btn.dataset.ref;
      const trx = state.keuanganTransactions.find((t) => t.reference_code === ref);
      if (trx) {
        state.draftEditTrx = {
          reference_code: trx.reference_code,
          category: trx.category,
          account_code: trx.account_code,
          amount: formatRupiah(trx.amount),
          status: trx.status,
          display_date_short: trx.display_date_short.replace('Des', 'Desember'),
        };
        state.dialog = { type: 'Kelola' };
        renderApp();
      }
      break;
    }

    case 'mark-trx-review': {
      const ref = state.draftEditTrx.reference_code;
      const res = await apiRequest(`/api/transactions/${encodeURIComponent(ref)}`, {
        method: 'PATCH',
        body: { status: 'Perlu ditinjau' },
      });
      if (res.ok) {
        state.notificationTitle = 'Perubahan tersimpan';
        state.notificationBody = `Status transaksi ${ref} diperbarui menjadi "Perlu ditinjau".`;
        state.dialog = { type: 'Berhasil' };
        await syncRoleData();
      }
      break;
    }

    case 'edit-trx-preset': {
      state.draftEditTrx.amount = 'Rp 875.000';
      renderApp();
      break;
    }

    case 'edit-trx-save': {
      const ref = state.draftEditTrx.reference_code;
      const res = await apiRequest(`/api/transactions/${encodeURIComponent(ref)}`, {
        method: 'PATCH',
        body: {
          category: state.draftEditTrx.category,
          amount: state.draftEditTrx.amount,
        },
      });
      if (!res.ok) {
        state.dialog = {
          type: 'Gagal',
          payload: { error: res.data?.error },
        };
        renderApp();
        return;
      }
      state.notificationTitle = 'Perubahan tersimpan';
      state.notificationBody = `Nominal transaksi ${ref} berhasil diperbarui menjadi ${formatRupiah(res.data.transaction.amount)}.`;
      state.dialog = { type: 'Berhasil' };
      await syncRoleData();
      break;
    }

    case 'select-muzakki-account': {
      const acc = btn.dataset.account || 'MZ-024';
      state.draftAccessReq = {
        account_code: acc,
        requested_fields: 'Nomor telepon',
        purpose: 'Verifikasi bukti kontribusi',
        expires_label: '15 Des 2026 · 17.00 WIB',
      };
      state.dialog = { type: 'Permintaan' };
      renderApp();
      break;
    }

    case 'submit-access-request': {
      const res = await apiRequest('/api/access-requests', {
        method: 'POST',
        body: state.draftAccessReq,
      });
      if (!res.ok) {
        state.notificationTitle = 'Permintaan ditolak validasi';
        state.notificationBody = res.data?.error || 'Tujuan dan atribut spesifik wajib diisi.';
        state.dialog = { type: 'Berhasil' };
        renderApp();
        return;
      }
      state.notificationTitle = 'Perubahan tersimpan';
      state.notificationBody = `Permintaan ${res.data.request.request_code} untuk akun ${res.data.request.account_code} berhasil diajukan dan menunggu persetujuan Muzakki.`;
      state.dialog = { type: 'Berhasil' };
      await syncRoleData();
      break;
    }

    case 'open-verifikasi-detail': {
      const code = btn.dataset.code || 'AKS-025';
      const reqObj = state.accessRequests.find((r) => r.request_code === code) || getPrimaryAks025();
      state.dialog = { type: 'Verifikasi', payload: { request: reqObj } };
      renderApp();
      break;
    }

    case 'open-permitted-attribute': {
      const code = btn.dataset.code || 'AKS-025';
      const reqObj = state.accessRequests.find((r) => r.request_code === code) || getPrimaryAks025();
      const res = await apiRequest(`/api/access-requests/${encodeURIComponent(code)}/attribute`);

      if (!res.ok || !res.data.relayed_envelope) {
        state.dialog = {
          type: 'Izin terkunci',
          payload: {
            request: reqObj,
            current_status: res.data?.current_status || reqObj.status,
          },
        };
        await syncRoleData();
        return;
      }

      // Dekripsi secara lokal menggunakan private key RSA-OAEP Admin Verifikasi
      const verKey = state.deviceKeys.ADMIN_VERIFIKASI;
      const decrypted = await decryptEnvelopeWithPrivateKey(
        res.data.relayed_envelope,
        verKey.privateKey
      );

      state.decryptedVerificationAttr = {
        request_code: res.data.request_code,
        field: decrypted.field || res.data.requested_fields,
        value: decrypted.value,
        purpose: res.data.purpose,
        expires: res.data.display_expires_full,
      };
      state.dialog = { type: 'Atribut', payload: { request: reqObj } };
      await refreshCryptoProof();
      renderApp();
      break;
    }
  }
}

// ============================================================================
// EVENT LISTENERS & BOOTSTRAP
// ============================================================================
function attachGlobalListeners() {
  document.addEventListener('click', (e) => {
    const actionEl = e.target.closest('[data-action]');
    if (actionEl) {
      e.preventDefault();
      handleAction(actionEl.dataset.action, actionEl);
    }
  });

  document.addEventListener('input', (e) => {
    const bind = e.target.dataset?.bind;
    if (!bind) return;
    if (bind.includes('.')) {
      const [parent, child] = bind.split('.');
      if (state[parent]) {
        state[parent][child] = e.target.value;
      }
    } else if (bind in state.portalForm) {
      state.portalForm[bind] = e.target.value;
    } else if (bind in state) {
      state[bind] = e.target.value;
    }
  });

  document.addEventListener('change', (e) => {
    const bind = e.target.dataset?.bind;
    if (!bind) return;
    if (bind.includes('.')) {
      const [parent, child] = bind.split('.');
      if (state[parent]) {
        state[parent][child] = e.target.value;
      }
    }
  });

  const btnToggleInspector = document.getElementById('btnToggleInspector');
  if (btnToggleInspector) {
    btnToggleInspector.addEventListener('click', async () => {
      state.inspectorOpen = !state.inspectorOpen;
      if (state.inspectorOpen) {
        await refreshCryptoProof();
      }
      renderInspectorPanel();
    });
  }

  const btnResetDemo = document.getElementById('btnResetDemo');
  if (btnResetDemo) {
    btnResetDemo.addEventListener('click', async () => {
      if (!canResetSimulation()) return;
      const res = await apiRequest('/api/demo/reset', { method: 'POST' });
      if (!res.ok) return;
      await clearAllDemoKeyrings();
      setSessionToken(null);
      state.user = null;
      state.inspectorOpen = false;
      state.cryptoProof = null;
      state.portalMode = 'Masuk';
      state.muzakkiProfile = { ...DEFAULT_MUZAKKI_PROFILE };
      state.dialog = null;
      await initializeClientKeyrings();
      renderApp();
    });
  }
}

async function bootstrap() {
  attachGlobalListeners();
  await initializeClientKeyrings();

  const cfgRes = await apiRequest('/api/auth/config');
  if (cfgRes.ok) {
    state.serverConfig = {
      demo_mode_enabled: Boolean(cfgRes.data.demo_mode_enabled),
      passwordless_demo_login_enabled: Boolean(cfgRes.data.passwordless_demo_login_enabled),
    };
  }

  if (getSessionToken()) {
    const me = await apiRequest('/api/auth/me');
    if (me.ok && me.data.user) {
      state.user = me.data.user;
      await syncRoleData();
      return;
    }
    setSessionToken(null);
  }

  renderApp();
}

bootstrap();
