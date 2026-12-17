// rdppk-cp.dll: the logon UI side. A credential provider filter catches the credentials an RDP
// client sent (with Network Level Authentication off, LogonUI gets them as a serialized
// KERB_INTERACTIVE_UNLOCK_LOGON) and, when the password is an rdp-pubkey token, sends them to
// our credential provider instead of the password one. That provider logs on automatically,
// handing Winlogon an MSV1_0_SUBAUTH_LOGON for rdppk-subauth.dll to check in LSASS. Nothing is
// verified here: LogonUI is not where the decision belongs.
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#define SECURITY_WIN32
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <security.h>
#include <shlwapi.h>
#include <wincred.h>

#include <new>
#include <stdarg.h>
#include <string.h>

#include "pack.h"
#include "sshsig.h"

// {26a0083d-045e-4b56-88b5-cf7300ce35af}
static const CLSID CLSID_Provider = {
    0x26a0083d, 0x045e, 0x4b56, {0x88, 0xb5, 0xcf, 0x73, 0x00, 0xce, 0x35, 0xaf}};
// {0726893a-6567-4ded-8201-0ad454309f0c}
static const CLSID CLSID_Filter = {
    0x0726893a, 0x6567, 0x4ded, {0x82, 0x01, 0x0a, 0xd4, 0x54, 0x30, 0x9f, 0x0c}};

static LONG g_refs;
static HINSTANCE g_inst;

static void logline(const char *fmt, ...) {
  char line[512];
  va_list ap;
  va_start(ap, fmt);
  int n = wvsprintfA(line, fmt, ap);
  va_end(ap);
  line[n++] = '\r';
  line[n++] = '\n';
  HANDLE h = CreateFileW(L"C:\\ProgramData\\rdp-pubkey\\cp.log", FILE_APPEND_DATA,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, 0, nullptr);
  if (h == INVALID_HANDLE_VALUE) return;
  DWORD w;
  WriteFile(h, line, (DWORD)n, &w, nullptr);
  CloseHandle(h);
}

// ---- unpacking what RDP gave LogonUI ----

struct RemoteCred {
  wchar_t domain[256];
  wchar_t user[256];
  char token[512];
  size_t token_len;
};

// a packed UNICODE_STRING: Buffer an offset from the start of the serialization
static bool unpack_string(const UNICODE_STRING &s, const BYTE *base, ULONG size, wchar_t *out,
                          size_t cap) {
  ULONG_PTR off = (ULONG_PTR)s.Buffer;
  if (s.Length % 2 || off > size || s.Length > size - off || s.Length / 2 >= cap) return false;
  memcpy(out, base + off, s.Length);
  out[s.Length / 2] = 0;
  return true;
}

// a KERB_INTERACTIVE_UNLOCK_LOGON (or plain KERB_INTERACTIVE_LOGON, its first member) whose
// password is an rdp-pubkey token
static bool parse_remote(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *cs, RemoteCred *rc) {
  if (!cs->rgbSerialization || cs->cbSerialization < sizeof(KERB_INTERACTIVE_LOGON)) return false;
  auto *kl = (const KERB_INTERACTIVE_LOGON *)cs->rgbSerialization;
  if (kl->MessageType != KerbInteractiveLogon && kl->MessageType != KerbWorkstationUnlockLogon)
    return false;
  wchar_t pw[512];
  if (!unpack_string(kl->LogonDomainName, cs->rgbSerialization, cs->cbSerialization, rc->domain,
                     256) ||
      !unpack_string(kl->UserName, cs->rgbSerialization, cs->cbSerialization, rc->user, 256) ||
      !unpack_string(kl->Password, cs->rgbSerialization, cs->cbSerialization, pw, 512))
    return false;
  // RDP's credentials may come protected (CredProtect) for this logon session
  CRED_PROTECTION_TYPE pt;
  wchar_t plain[512];
  DWORD pl = 512;
  if (CredIsProtectedW(pw, &pt) && pt != CredUnprotected &&
      CredUnprotectW(FALSE, pw, (DWORD)wcslen(pw) + 1, plain, &pl))
    wcscpy(pw, plain);
  int n = WideCharToMultiByte(CP_UTF8, 0, pw, -1, rc->token, sizeof rc->token, nullptr, nullptr);
  SecureZeroMemory(pw, sizeof pw);
  SecureZeroMemory(plain, sizeof plain);
  if (n <= 1) return false;
  rc->token_len = (size_t)n - 1;
  return strncmp(rc->token, RDPPK_TOKEN_PREFIX, strlen(RDPPK_TOKEN_PREFIX)) == 0;
}

// ---- the credential ----

enum { FIELD_LABEL, FIELD_COUNT };

static const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR g_fields[FIELD_COUNT] = {
    {FIELD_LABEL, CPFT_LARGE_TEXT, const_cast<wchar_t *>(L"SSH key"), {0}},
};

class Credential : public ICredentialProviderCredential {
  LONG refs_ = 1;
  RemoteCred rc_;
  CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus_;

 public:
  Credential(const RemoteCred &rc, CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus) : rc_(rc), cpus_(cpus) {
    InterlockedIncrement(&g_refs);
  }
  ~Credential() {
    SecureZeroMemory(&rc_, sizeof rc_);
    InterlockedDecrement(&g_refs);
  }
  IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&refs_); }
  IFACEMETHODIMP_(ULONG) Release() override {
    LONG r = InterlockedDecrement(&refs_);
    if (!r) delete this;
    return r;
  }
  IFACEMETHODIMP QueryInterface(REFIID riid, void **ppv) override {
    if (riid == IID_IUnknown || riid == IID_ICredentialProviderCredential) {
      *ppv = static_cast<ICredentialProviderCredential *>(this);
      AddRef();
      return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
  }
  IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents *) override { return S_OK; }
  IFACEMETHODIMP UnAdvise() override { return S_OK; }
  IFACEMETHODIMP SetSelected(BOOL *autoLogon) override {
    *autoLogon = TRUE;
    return S_OK;
  }
  IFACEMETHODIMP SetDeselected() override { return S_OK; }
  IFACEMETHODIMP GetFieldState(DWORD id, CREDENTIAL_PROVIDER_FIELD_STATE *s,
                               CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE *is) override {
    if (id >= FIELD_COUNT) return E_INVALIDARG;
    *s = CPFS_DISPLAY_IN_BOTH;
    *is = CPFIS_NONE;
    return S_OK;
  }
  IFACEMETHODIMP GetStringValue(DWORD id, PWSTR *v) override {
    if (id != FIELD_LABEL) return E_INVALIDARG;
    return SHStrDupW(L"SSH key", v);
  }
  IFACEMETHODIMP GetBitmapValue(DWORD, HBITMAP *) override { return E_NOTIMPL; }
  IFACEMETHODIMP GetCheckboxValue(DWORD, BOOL *, PWSTR *) override { return E_NOTIMPL; }
  IFACEMETHODIMP GetSubmitButtonValue(DWORD, DWORD *) override { return E_NOTIMPL; }
  IFACEMETHODIMP GetComboBoxValueCount(DWORD, DWORD *, DWORD *) override { return E_NOTIMPL; }
  IFACEMETHODIMP GetComboBoxValueAt(DWORD, DWORD, PWSTR *) override { return E_NOTIMPL; }
  IFACEMETHODIMP SetStringValue(DWORD, PCWSTR) override { return E_NOTIMPL; }
  IFACEMETHODIMP SetCheckboxValue(DWORD, BOOL) override { return E_NOTIMPL; }
  IFACEMETHODIMP SetComboBoxSelectedValue(DWORD, DWORD) override { return E_NOTIMPL; }
  IFACEMETHODIMP CommandLinkClicked(DWORD) override { return E_NOTIMPL; }

  IFACEMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE *resp,
                                  CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *cs,
                                  PWSTR *status, CREDENTIAL_PROVIDER_STATUS_ICON *icon) override {
    *status = nullptr;
    *icon = CPSI_NONE;
    HANDLE lsa;
    if (LsaConnectUntrusted(&lsa)) return E_FAIL;
    LSA_STRING name = {(USHORT)strlen(MSV1_0_PACKAGE_NAME),
                       (USHORT)(strlen(MSV1_0_PACKAGE_NAME) + 1),
                       const_cast<char *>(MSV1_0_PACKAGE_NAME)};
    ULONG pkg;
    NTSTATUS st = LsaLookupAuthenticationPackage(lsa, &name, &pkg);
    LsaDeregisterLogonProcess(lsa);
    if (st) return HRESULT_FROM_NT(st);
    // the user's own machine: local accounts only
    wchar_t domain[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD dl = MAX_COMPUTERNAME_LENGTH + 1;
    GetComputerNameW(domain, &dl);
    ULONG len;
    void *buf = rdppk_pack_subauth(domain, rc_.user, rc_.token, rc_.token_len, 1, &len,
                                   [](size_t n) { return CoTaskMemAlloc(n); });
    if (!buf) return E_OUTOFMEMORY;
    cs->ulAuthenticationPackage = pkg;
    cs->clsidCredentialProvider = CLSID_Provider;
    cs->rgbSerialization = (BYTE *)buf;
    cs->cbSerialization = len;
    *resp = CPGSR_RETURN_CREDENTIAL_FINISHED;
    logline("rdppk-cp: serialized a logon for %ls (scenario %d)", rc_.user, (int)cpus_);
    return S_OK;
  }
  IFACEMETHODIMP ReportResult(NTSTATUS st, NTSTATUS sub, PWSTR *status,
                              CREDENTIAL_PROVIDER_STATUS_ICON *icon) override {
    logline("rdppk-cp: logon of %ls: 0x%08lx/0x%08lx", rc_.user, st, sub);
    *status = nullptr;
    *icon = CPSI_NONE;
    return S_OK;
  }
};

// ---- the provider ----

class Provider : public ICredentialProvider {
  LONG refs_ = 1;
  CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus_ = CPUS_INVALID;
  bool have_ = false;
  RemoteCred rc_;

 public:
  Provider() { InterlockedIncrement(&g_refs); }
  ~Provider() {
    SecureZeroMemory(&rc_, sizeof rc_);
    InterlockedDecrement(&g_refs);
  }
  IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&refs_); }
  IFACEMETHODIMP_(ULONG) Release() override {
    LONG r = InterlockedDecrement(&refs_);
    if (!r) delete this;
    return r;
  }
  IFACEMETHODIMP QueryInterface(REFIID riid, void **ppv) override {
    if (riid == IID_IUnknown || riid == IID_ICredentialProvider) {
      *ppv = static_cast<ICredentialProvider *>(this);
      AddRef();
      return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
  }
  IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD) override {
    if (cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION) return E_NOTIMPL;
    cpus_ = cpus;
    return S_OK;
  }
  IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *cs) override {
    if (cs->clsidCredentialProvider != CLSID_Provider) return E_INVALIDARG;
    have_ = parse_remote(cs, &rc_);
    logline("rdppk-cp: SetSerialization: %s", have_ ? "an rdp-pubkey token" : "not ours");
    return have_ ? S_OK : E_INVALIDARG;
  }
  IFACEMETHODIMP Advise(ICredentialProviderEvents *, UINT_PTR) override { return S_OK; }
  IFACEMETHODIMP UnAdvise() override { return S_OK; }
  IFACEMETHODIMP GetFieldDescriptorCount(DWORD *n) override {
    *n = FIELD_COUNT;
    return S_OK;
  }
  IFACEMETHODIMP GetFieldDescriptorAt(DWORD i, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR **d) override {
    if (i >= FIELD_COUNT) return E_INVALIDARG;
    auto *c = (CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR *)CoTaskMemAlloc(sizeof **d);
    if (!c) return E_OUTOFMEMORY;
    *c = g_fields[i];
    if (FAILED(SHStrDupW(g_fields[i].pszLabel, &c->pszLabel))) {
      CoTaskMemFree(c);
      return E_OUTOFMEMORY;
    }
    *d = c;
    return S_OK;
  }
  // a tile only for a remote logon that brought a token, and then logging on at once
  IFACEMETHODIMP GetCredentialCount(DWORD *count, DWORD *def, BOOL *autoLogon) override {
    *count = have_ ? 1 : 0;
    *def = have_ ? 0 : CREDENTIAL_PROVIDER_NO_DEFAULT;
    *autoLogon = have_;
    return S_OK;
  }
  IFACEMETHODIMP GetCredentialAt(DWORD i, ICredentialProviderCredential **c) override {
    if (!have_ || i) return E_INVALIDARG;
    *c = new (std::nothrow) Credential(rc_, cpus_);
    return *c ? S_OK : E_OUTOFMEMORY;
  }
};

// ---- the filter ----

class TokenFilter : public ICredentialProviderFilter {
  LONG refs_ = 1;

 public:
  TokenFilter() { InterlockedIncrement(&g_refs); }
  ~TokenFilter() { InterlockedDecrement(&g_refs); }
  IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&refs_); }
  IFACEMETHODIMP_(ULONG) Release() override {
    LONG r = InterlockedDecrement(&refs_);
    if (!r) delete this;
    return r;
  }
  IFACEMETHODIMP QueryInterface(REFIID riid, void **ppv) override {
    if (riid == IID_IUnknown || riid == IID_ICredentialProviderFilter) {
      *ppv = static_cast<ICredentialProviderFilter *>(this);
      AddRef();
      return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
  }
  // every provider stays
  IFACEMETHODIMP Filter(CREDENTIAL_PROVIDER_USAGE_SCENARIO, DWORD, GUID *, BOOL *,
                        DWORD) override {
    return S_OK;
  }
  // RDP's credentials go to our provider when the password is a token
  IFACEMETHODIMP UpdateRemoteCredential(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *in,
                                        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *out) override {
    RemoteCred rc;
    bool ours = parse_remote(in, &rc);
    logline("rdppk-cp: UpdateRemoteCredential (%lu bytes, package %lu): %s", in->cbSerialization,
            in->ulAuthenticationPackage, ours ? "an rdp-pubkey token" : "not ours");
    SecureZeroMemory(&rc, sizeof rc);
    if (!ours) return E_NOTIMPL;
    out->ulAuthenticationPackage = in->ulAuthenticationPackage;
    out->clsidCredentialProvider = CLSID_Provider;
    out->cbSerialization = in->cbSerialization;
    out->rgbSerialization = (BYTE *)CoTaskMemAlloc(in->cbSerialization);
    if (!out->rgbSerialization) return E_OUTOFMEMORY;
    memcpy(out->rgbSerialization, in->rgbSerialization, in->cbSerialization);
    return S_OK;
  }
};

// ---- COM ----

template <class T>
class Factory : public IClassFactory {
 public:
  IFACEMETHODIMP_(ULONG) AddRef() override { return 2; }
  IFACEMETHODIMP_(ULONG) Release() override { return 1; }
  IFACEMETHODIMP QueryInterface(REFIID riid, void **ppv) override {
    if (riid == IID_IUnknown || riid == IID_IClassFactory) {
      *ppv = static_cast<IClassFactory *>(this);
      return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
  }
  IFACEMETHODIMP CreateInstance(IUnknown *outer, REFIID riid, void **ppv) override {
    *ppv = nullptr;
    if (outer) return CLASS_E_NOAGGREGATION;
    T *t = new (std::nothrow) T();
    if (!t) return E_OUTOFMEMORY;
    HRESULT hr = t->QueryInterface(riid, ppv);
    t->Release();
    return hr;
  }
  IFACEMETHODIMP LockServer(BOOL lock) override {
    if (lock)
      InterlockedIncrement(&g_refs);
    else
      InterlockedDecrement(&g_refs);
    return S_OK;
  }
};

static Factory<Provider> g_provider_factory;
static Factory<TokenFilter> g_filter_factory;

extern "C" BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID) {
  if (reason == DLL_PROCESS_ATTACH) {
    g_inst = inst;
    DisableThreadLibraryCalls(inst);
  }
  return TRUE;
}

extern "C" HRESULT __stdcall DllCanUnloadNow() { return g_refs ? S_FALSE : S_OK; }

extern "C" HRESULT __stdcall DllGetClassObject(REFCLSID clsid, REFIID riid, void **ppv) {
  if (clsid == CLSID_Provider) return g_provider_factory.QueryInterface(riid, ppv);
  if (clsid == CLSID_Filter) return g_filter_factory.QueryInterface(riid, ppv);
  *ppv = nullptr;
  return CLASS_E_CLASSNOTAVAILABLE;
}
