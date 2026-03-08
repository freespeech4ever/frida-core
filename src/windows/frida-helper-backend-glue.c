#include "frida-helper-backend.h"

#include <gio/gio.h>
#include <gum/gum.h>
#include <gum/arch-arm64/gumarm64writer.h>
#include <gum/arch-x86/gumx86writer.h>

#include <windows.h>
#include <tlhelp32.h>
#include <strsafe.h>

#define CHECK_OS_RESULT(n1, cmp, n2, op) \
  if (!((n1) cmp (n2))) \
  { \
    failed_operation = op; \
    goto os_failure; \
  }

#define CHECK_NT_RESULT(n1, cmp, n2, op) \
  if (!((n1) cmp (n2))) \
  { \
    failed_operation = op; \
    goto nt_failure; \
  }

typedef struct _FridaInjectInstance FridaInjectInstance;
typedef struct _FridaInjectionDetails FridaInjectionDetails;
typedef struct _FridaRemoteWorkerContext FridaRemoteWorkerContext;

struct _FridaInjectInstance
{
  HANDLE process_handle;
  gpointer free_address;
  gpointer stay_resident_address;
};

struct _FridaInjectionDetails
{
  HANDLE process_handle;
  const WCHAR * dll_path;
  const gchar * entrypoint_name;
  const gchar * entrypoint_data;
};

struct _FridaRemoteWorkerContext
{
  gboolean stay_resident;

  gpointer load_library_impl;
  gpointer get_proc_address_impl;
  gpointer free_library_impl;
  gpointer virtual_free_impl;
  gpointer get_last_error_impl;

  WCHAR dll_path[MAX_PATH + 1];
  gchar entrypoint_name[256];
  gchar entrypoint_data[MAX_PATH + 1];

  gpointer entrypoint;
  gpointer argument;
};

typedef struct _RtlClientId RtlClientId;

struct _RtlClientId
{
  SIZE_T unique_process;
  SIZE_T unique_thread;
};

typedef NTSTATUS (WINAPI * RtlCreateUserThreadFunc) (HANDLE process, SECURITY_DESCRIPTOR * sec,
    BOOLEAN create_suspended, ULONG stack_zero_bits, SIZE_T * stack_reserved, SIZE_T * stack_commit,
    LPTHREAD_START_ROUTINE start_address, LPVOID parameter, HANDLE * thread_handle, RtlClientId * result);

typedef enum _EP_SECTION_INHERIT {
  ViewShare = 1,
  ViewUnmap = 2
} EP_SECTION_INHERIT;

typedef NTSTATUS (NTAPI *pfnNtCreateSection)(PHANDLE, ACCESS_MASK, PVOID,
    PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (NTAPI *pfnNtMapViewOfSection)(HANDLE, HANDLE, PVOID*,
    ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, EP_SECTION_INHERIT, ULONG, ULONG);
typedef NTSTATUS (NTAPI *pfnNtUnmapViewOfSection)(HANDLE, PVOID);
typedef NTSTATUS (NTAPI *pfnNtSuspendProcess)(HANDLE);
typedef NTSTATUS (NTAPI *pfnNtResumeProcess)(HANDLE);

static void frida_propagate_open_process_error (guint32 pid, DWORD os_error, GError ** error);
static gboolean frida_enable_debug_privilege (void);

static gboolean frida_remote_worker_context_init (FridaRemoteWorkerContext * rwc, FridaInjectionDetails * details, GError ** error);
static gsize frida_remote_worker_context_emit_payload (FridaRemoteWorkerContext * rwc, gpointer code);
static void frida_remote_worker_context_destroy (FridaRemoteWorkerContext * rwc, FridaInjectionDetails * details);

static gboolean frida_remote_worker_context_has_resolved_all_kernel32_functions (const FridaRemoteWorkerContext * rwc);
static gboolean frida_remote_worker_context_collect_kernel32_export (const GumExportDetails * details, gpointer user_data);

static gboolean frida_file_exists_and_is_readable (const WCHAR * filename);

static guint8 *
frida_map_dll_to_section (const guint8 * raw, gsize raw_size, guintptr new_base, gsize * out_img_size)
{
  IMAGE_DOS_HEADER * dos = (IMAGE_DOS_HEADER *) raw;
  if (raw_size < sizeof (IMAGE_DOS_HEADER) || dos->e_magic != IMAGE_DOS_SIGNATURE)
    return NULL;

  IMAGE_NT_HEADERS * nt = (IMAGE_NT_HEADERS *) (raw + dos->e_lfanew);
  if (nt->Signature != IMAGE_NT_SIGNATURE)
    return NULL;

  DWORD img_size = nt->OptionalHeader.SizeOfImage;
  guint8 * img = g_malloc0 (img_size);
  memcpy (img, raw, nt->OptionalHeader.SizeOfHeaders);

  IMAGE_SECTION_HEADER * sec = IMAGE_FIRST_SECTION (nt);
  for (int i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++)
  {
    if (!sec->SizeOfRawData || sec->PointerToRawData + sec->SizeOfRawData > raw_size)
      continue;
    SIZE_T copy_size = sec->SizeOfRawData < sec->Misc.VirtualSize ? sec->SizeOfRawData : sec->Misc.VirtualSize;
    memcpy (img + sec->VirtualAddress, raw + sec->PointerToRawData, copy_size);
  }

  IMAGE_NT_HEADERS * new_nt = (IMAGE_NT_HEADERS *) (img + dos->e_lfanew);
  gint64 delta = (gint64) new_base - (gint64) new_nt->OptionalHeader.ImageBase;
  IMAGE_DATA_DIRECTORY * rel_dir = &new_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];

  if (delta != 0 && rel_dir->VirtualAddress != 0)
  {
    IMAGE_BASE_RELOCATION * blk = (IMAGE_BASE_RELOCATION *) (img + rel_dir->VirtualAddress);
    while (blk->VirtualAddress && (guint8 *) blk < img + rel_dir->VirtualAddress + rel_dir->Size)
    {
      guint16 * entry = (guint16 *) ((guint8 *) blk + sizeof (*blk));
      DWORD cnt = (blk->SizeOfBlock - sizeof (*blk)) / 2;
      for (DWORD k = 0; k < cnt; k++)
      {
        if ((entry[k] >> 12) == IMAGE_REL_BASED_DIR64)
          *(guintptr *) (img + blk->VirtualAddress + (entry[k] & 0xFFF)) += delta;
        else if ((entry[k] >> 12) == IMAGE_REL_BASED_HIGHLOW)
          *(guint32 *) (img + blk->VirtualAddress + (entry[k] & 0xFFF)) += (guint32) delta;
      }
      blk = (IMAGE_BASE_RELOCATION *) ((guint8 *) blk + blk->SizeOfBlock);
    }
  }

  IMAGE_DATA_DIRECTORY * imp_dir = &new_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
  if (imp_dir->VirtualAddress != 0)
  {
    IMAGE_IMPORT_DESCRIPTOR * d = (IMAGE_IMPORT_DESCRIPTOR *) (img + imp_dir->VirtualAddress);
    while (d->Name)
    {
      const char * dll_name = (const char *) (img + d->Name);
      HMODULE h = GetModuleHandleA (dll_name);
      if (!h)
        h = LoadLibraryA (dll_name);

      if (h)
      {
        ULONG_PTR * thunk = (ULONG_PTR *) (img + d->FirstThunk);
        ULONG_PTR * orig = d->OriginalFirstThunk ? (ULONG_PTR *) (img + d->OriginalFirstThunk) : thunk;
        while (*orig)
        {
          FARPROC fn;
#if defined (_M_X64) || defined (__x86_64__) || defined (_M_ARM64)
          if (*orig & IMAGE_ORDINAL_FLAG64)
#else
          if (*orig & IMAGE_ORDINAL_FLAG32)
#endif
            fn = GetProcAddress (h, (LPCSTR) (*orig & 0xFFFF));
          else
            fn = GetProcAddress (h, ((IMAGE_IMPORT_BY_NAME *) (img + *orig))->Name);

          *thunk++ = (ULONG_PTR) fn;
          orig++;
        }
      }
      d++;
    }
  }

  if (out_img_size)
    *out_img_size = img_size;

  return img;
}

void
_frida_windows_helper_backend_inject_library_file (guint32 pid, const gchar * path, const gchar * inject_method, const gchar * stealth_execution_method, const gchar * entrypoint, const gchar * data,
    void ** inject_instance, void ** waitable_thread_handle, GError ** error)
{
  gboolean success = FALSE;
  const gchar * failed_operation;
  NTSTATUS nt_status;
  FridaInjectionDetails details;
  DWORD desired_access;
  HANDLE thread_handle = NULL;
  gboolean rwc_initialized = FALSE;
  FridaRemoteWorkerContext rwc;
  FridaInjectInstance * instance;

  details.dll_path = (WCHAR *) g_utf8_to_utf16 (path, -1, NULL, NULL, NULL);
  details.entrypoint_name = entrypoint;
  details.entrypoint_data = data;
  details.process_handle = NULL;

  if (!frida_file_exists_and_is_readable (details.dll_path))
    goto invalid_path;

  frida_enable_debug_privilege ();

  desired_access =
      PROCESS_DUP_HANDLE    | /* duplicatable handle                  */
      PROCESS_VM_OPERATION  | /* for VirtualProtectEx and mem access  */
      PROCESS_VM_READ       | /*   ReadProcessMemory                  */
      PROCESS_VM_WRITE      | /*   WriteProcessMemory                 */
      PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION;

  details.process_handle = OpenProcess (desired_access, FALSE, pid);
  CHECK_OS_RESULT (details.process_handle, !=, NULL, "OpenProcess");

  if (g_strcmp0 (inject_method, "stealth") == 0)
  {
    HANDLE h_file = CreateFileW (details.dll_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h_file == INVALID_HANDLE_VALUE)
    {
      failed_operation = "CreateFileW payload";
      goto os_failure;
    }

    DWORD file_size = GetFileSize (h_file, NULL);
    guint8 * raw_dll = g_malloc (file_size);
    DWORD bytes_read;
    ReadFile (h_file, raw_dll, file_size, &bytes_read, NULL);
    CloseHandle (h_file);

    IMAGE_DOS_HEADER * dos = (IMAGE_DOS_HEADER *) raw_dll;
    IMAGE_NT_HEADERS * nt = (IMAGE_NT_HEADERS *) (raw_dll + dos->e_lfanew);
    DWORD img_size = nt->OptionalHeader.SizeOfImage;
    DWORD ep_rva = nt->OptionalHeader.AddressOfEntryPoint;

    /* Space for mapped DLL + PIC stub + shared data */
    DWORD total_size = (img_size + 1024 + 1024 + 0xFFF) & ~0xFFF;

    HMODULE ntdll = GetModuleHandleW (L"ntdll.dll");
    pfnNtCreateSection fNtCreateSection = (pfnNtCreateSection) GetProcAddress (ntdll, "NtCreateSection");
    pfnNtMapViewOfSection fNtMapViewOfSection = (pfnNtMapViewOfSection) GetProcAddress (ntdll, "NtMapViewOfSection");
    pfnNtSuspendProcess fNtSuspendProcess = (pfnNtSuspendProcess) GetProcAddress (ntdll, "NtSuspendProcess");
    pfnNtResumeProcess fNtResumeProcess = (pfnNtResumeProcess) GetProcAddress (ntdll, "NtResumeProcess");

    HANDLE h_section = NULL;
    LARGE_INTEGER sec_sz = { .QuadPart = total_size };
    nt_status = fNtCreateSection (&h_section, SECTION_MAP_READ | SECTION_MAP_WRITE | SECTION_MAP_EXECUTE, NULL, &sec_sz, PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL);
    CHECK_NT_RESULT (nt_status, ==, 0, "NtCreateSection");

    fNtSuspendProcess (details.process_handle);

    PVOID local_view = NULL;
    SIZE_T view_sz = 0;
    nt_status = fNtMapViewOfSection (h_section, GetCurrentProcess (), &local_view, 0, 0, NULL, &view_sz, ViewShare, 0, PAGE_EXECUTE_READWRITE);
    if (nt_status != 0)
    {
      fNtResumeProcess (details.process_handle);
      failed_operation = "NtMapViewOfSection (local)";
      goto nt_failure;
    }

    PVOID remote_view = NULL;
    view_sz = 0;
    nt_status = fNtMapViewOfSection (h_section, details.process_handle, &remote_view, 0, 0, NULL, &view_sz, ViewShare, 0, PAGE_EXECUTE_READWRITE);
    if (nt_status != 0)
    {
      fNtResumeProcess (details.process_handle);
      failed_operation = "NtMapViewOfSection (remote)";
      goto nt_failure;
    }

    gsize out_img_size;
    guint8 * mapped_img = frida_map_dll_to_section (raw_dll, file_size, (guintptr) remote_view, &out_img_size);
    g_free (raw_dll);

    if (!mapped_img)
    {
      fNtResumeProcess (details.process_handle);
      failed_operation = "frida_map_dll_to_section";
      goto os_failure;
    }

    memcpy (local_view, mapped_img, out_img_size);
    g_free (mapped_img);

    rwc_initialized = FALSE;

    if (g_strcmp0 (stealth_execution_method, "bti") == 0)
    {
#if defined (_M_X64) || defined (__x86_64__) || defined (_M_IX86) || defined (__i386__)
      guint8 * sb = (guint8 *) local_view + img_size;
      guintptr stub_entry = (guintptr) remote_view + img_size + 0x0E;
      
      gum_init ();
      gsize stub_size = frida_remote_worker_context_emit_stealth_stub (remote_view, ep_rva, sb + 0x0E);

      sb[0] = 0xFF; sb[1] = 0x25; *((guint32*) (sb + 2)) = 0; /* JMP [RIP+0] */
      *((guint64*) (sb + 6)) = stub_entry; 

      int jmp_patch_off = 0x0E + stub_size - 10; /* Roughly where the continuation JMP is */

      PVOID bti_addr = GetProcAddress (ntdll, "BaseThreadInitThunk");
      if (!bti_addr)
        bti_addr = GetProcAddress (GetModuleHandleW (L"kernel32.dll"), "BaseThreadInitThunk");

      guint8 bti_wow[16] = {0};
      SIZE_T bti_rd = 0;
      ReadProcessMemory (details.process_handle, bti_addr, bti_wow, sizeof (bti_wow), &bti_rd);

      guintptr bti_continuation = (guintptr) bti_addr;
      if (bti_wow[0] == 0xE9) {
          int32_t disp = 0;
          memcpy(&disp, bti_wow + 1, 4);
          bti_continuation = (guintptr)bti_addr + 5 + (int64_t)disp;
      } else if (bti_wow[0] == 0xFF && bti_wow[1] == 0x25) {
          memcpy(&bti_continuation, bti_wow + 6, 8);
      }

      memcpy ((guint8 *) local_view + img_size + jmp_patch_off + 2, &bti_continuation, 8);

      /* Find slot in kernel32 for relay */
      HMODULE k32 = GetModuleHandleW (L"kernel32.dll");
      IMAGE_DOS_HEADER * k32_dos = (IMAGE_DOS_HEADER *) k32;
      IMAGE_NT_HEADERS * k32_nt = (IMAGE_NT_HEADERS *) ((guint8 *) k32 + k32_dos->e_lfanew);
      IMAGE_SECTION_HEADER * k32_sec = IMAGE_FIRST_SECTION (k32_nt);
      PVOID relay_slot = NULL;
      for (int i = 0; i < k32_nt->FileHeader.NumberOfSections; i++, k32_sec++)
      {
        if (!(k32_sec->Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        guint8 * base = (guint8 *) k32 + k32_sec->VirtualAddress;
        SIZE_T sz = k32_sec->Misc.VirtualSize;
        for (SIZE_T j = 0; j + 14 < sz; j++) {
          gboolean all_cc = TRUE;
          for (int k = 0; k < 14; k++) if (base[j+k] != 0xCC) { all_cc = FALSE; break; }
          if (all_cc) { relay_slot = base + j; break; }
        }
        if (relay_slot) break;
      }

      if (relay_slot)
      {
#if defined (_M_X64) || defined (__x86_64__)
        guint8 relay[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
        guint64 stub_entry_abs = (guint64) stub_entry;
        memcpy (relay + 6, &stub_entry_abs, 8);

        SIZE_T wr;
        WriteProcessMemory (details.process_handle, relay_slot, relay, 14, &wr);

        gint64 e9_disp = (gint64) ((guintptr) relay_slot) - (gint64) ((guintptr) bti_addr + 5);
        guint8 e9_patch[5] = { 0xE9 };
        guint32 disp32 = (guint32) e9_disp;
        memcpy (e9_patch + 1, &disp32, 4);

        FlushInstructionCache (GetCurrentProcess (), local_view, total_size);

        WriteProcessMemory (details.process_handle, bti_addr, e9_patch, sizeof (e9_patch), &wr);
#elif defined (HAVE_ARM64)
        /* On ARM64 we can just use a direct B branch if it's within range, or an LDR + BR */
        /* For simplicity, assume BTI is patched with a wide indirect branch */
        GumArm64Writer cw;
        guint8 relay[16];
        gum_arm64_writer_init (&cw, relay);
        gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X16, (guintptr) stub_entry);
        gum_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X16);
        gum_arm64_writer_flush (&cw);
        SIZE_T relay_sz = gum_arm64_writer_offset (&cw);
        gum_arm64_writer_clear (&cw);
        
        SIZE_T wr;
        WriteProcessMemory (details.process_handle, relay_slot, relay, relay_sz, &wr);

        /* Patch BTI with a branch to the relay */
        guint8 bti_patch[4];
        gum_arm64_writer_init (&cw, bti_patch);
        cw.pc = (guintptr) bti_addr;
        gum_arm64_writer_put_b_imm (&cw, (guintptr) relay_slot);
        gum_arm64_writer_flush (&cw);
        gum_arm64_writer_clear (&cw);

        FlushInstructionCache (GetCurrentProcess (), local_view, total_size);
        WriteProcessMemory (details.process_handle, bti_addr, bti_patch, sizeof (bti_patch), &wr);
#endif
      }

      /* Needs asynchronous polling to restore BTI, omitted here for simplicity while testing */
#else
      failed_operation = "Stealth execution method BTI not supported on non-x64 architecture";
      goto os_failure;
#endif
    }
    else
    {
      /* Thread execution method */
      RtlCreateUserThreadFunc rtl_create_user_thread;
      RtlClientId client_id;

      rtl_create_user_thread = (RtlCreateUserThreadFunc) GetProcAddress (GetModuleHandleW (L"ntdll.dll"), "RtlCreateUserThread");
      nt_status = rtl_create_user_thread (details.process_handle, NULL, FALSE, 0, NULL, NULL,
          GUM_POINTER_TO_FUNCPTR (LPTHREAD_START_ROUTINE, (guint8 *) remote_view + ep_rva), remote_view, &thread_handle, &client_id);
      CHECK_NT_RESULT (nt_status, == , 0, "RtlCreateUserThread");
    }

    fNtResumeProcess (details.process_handle);
  }
  else
  {
    /* Fallback to default FRIDA injection */
    if (!frida_remote_worker_context_init (&rwc, &details, error))
      goto beach;
    rwc_initialized = TRUE;

    thread_handle = CreateRemoteThread (details.process_handle, NULL, 0, GUM_POINTER_TO_FUNCPTR (LPTHREAD_START_ROUTINE, rwc.entrypoint),
        rwc.argument, 0, NULL);
    if (thread_handle == NULL)
    {
      RtlCreateUserThreadFunc rtl_create_user_thread;
      RtlClientId client_id;

      rtl_create_user_thread = (RtlCreateUserThreadFunc) GetProcAddress (GetModuleHandleW (L"ntdll.dll"), "RtlCreateUserThread");
      nt_status = rtl_create_user_thread (details.process_handle, NULL, FALSE, 0, NULL, NULL,
          GUM_POINTER_TO_FUNCPTR (LPTHREAD_START_ROUTINE, rwc.entrypoint), rwc.argument, &thread_handle, &client_id);
      CHECK_NT_RESULT (nt_status, == , 0, "RtlCreateUserThread");
    }
  }

  instance = g_slice_new (FridaInjectInstance);
  instance->process_handle = details.process_handle;
  details.process_handle = NULL;
  
  if (rwc_initialized)
  {
    instance->free_address = rwc.entrypoint;
    instance->stay_resident_address = (guint8 *) rwc.argument + G_STRUCT_OFFSET (FridaRemoteWorkerContext, stay_resident);
  }
  else
  {
    instance->free_address = NULL;
    instance->stay_resident_address = NULL;
  }

  *inject_instance = instance;

  *waitable_thread_handle = thread_handle;
  thread_handle = NULL;

  success = TRUE;

  goto beach;

  /* ERRORS */
invalid_path:
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_INVALID_ARGUMENT,
        "Unable to find DLL at '%s'",
        path);
    goto beach;
  }
os_failure:
  {
    DWORD os_error;

    os_error = GetLastError ();

    if (details.process_handle == NULL)
    {
      frida_propagate_open_process_error (pid, os_error, error);
    }
    else
    {
      g_set_error (error,
          FRIDA_ERROR,
          (os_error == ERROR_ACCESS_DENIED) ? FRIDA_ERROR_PERMISSION_DENIED : FRIDA_ERROR_NOT_SUPPORTED,
          "Unexpected error while attaching to process with pid %u (%s returned 0x%08lx)",
          pid, failed_operation, os_error);
    }

    goto beach;
  }
nt_failure:
  {
    gint code;

    if (nt_status == 0xC0000022) /* STATUS_ACCESS_DENIED */
      code = FRIDA_ERROR_PERMISSION_DENIED;
    else
      code = FRIDA_ERROR_NOT_SUPPORTED;

    g_set_error (error,
        FRIDA_ERROR,
        code,
        "Unexpected error while attaching to process with pid %u (%s returned 0x%08lx)",
        pid, failed_operation, nt_status);
    goto beach;
  }

beach:
  {
    if (!success && rwc_initialized)
      frida_remote_worker_context_destroy (&rwc, &details);

    if (thread_handle != NULL)
      CloseHandle (thread_handle);

    if (details.process_handle != NULL)
      CloseHandle (details.process_handle);

    g_free ((gpointer) details.dll_path);
  }
}

void
_frida_windows_helper_backend_free_inject_instance (void * inject_instance, gboolean * is_resident)
{
  FridaInjectInstance * instance = inject_instance;
  gboolean stay_resident;
  SIZE_T n_bytes_read;

  if (ReadProcessMemory (instance->process_handle, instance->stay_resident_address, &stay_resident, sizeof (stay_resident),
      &n_bytes_read) && n_bytes_read == sizeof (stay_resident))
  {
    *is_resident = stay_resident;
  }
  else
  {
    *is_resident = FALSE;
  }

  VirtualFreeEx (instance->process_handle, instance->free_address, 0, MEM_RELEASE);

  CloseHandle (instance->process_handle);

  g_slice_free (FridaInjectInstance, instance);
}

static void
frida_propagate_open_process_error (guint32 pid, DWORD os_error, GError ** error)
{
  if (os_error == ERROR_INVALID_PARAMETER)
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_PROCESS_NOT_FOUND,
        "Unable to find process with pid %u",
        pid);
  }
  else if (os_error == ERROR_ACCESS_DENIED)
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_PERMISSION_DENIED,
        "Unable to access process with pid %u from the current user account",
        pid);
  }
  else
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_NOT_SUPPORTED,
        "Unable to access process with pid %u due to an unexpected error (OpenProcess returned 0x%08lx)",
        pid, os_error);
  }
}

static gboolean
frida_enable_debug_privilege (void)
{
  static gboolean enabled = FALSE;
  gboolean success = FALSE;
  HANDLE token = NULL;
  TOKEN_PRIVILEGES privileges;
  LUID_AND_ATTRIBUTES * p = &privileges.Privileges[0];

  if (enabled)
    return TRUE;

  if (!OpenProcessToken (GetCurrentProcess (), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &token))
    goto beach;

  privileges.PrivilegeCount = 1;
  if (!LookupPrivilegeValueW (NULL, L"SeDebugPrivilege", &p->Luid))
    goto beach;
  p->Attributes = SE_PRIVILEGE_ENABLED;

  if (!AdjustTokenPrivileges (token, FALSE, &privileges, 0, NULL, NULL))
    goto beach;

  if (GetLastError () == ERROR_NOT_ALL_ASSIGNED)
    goto beach;

  enabled = TRUE;
  success = TRUE;

beach:
  if (token != NULL)
    CloseHandle (token);

  return success;
}

static gboolean
frida_remote_worker_context_init (FridaRemoteWorkerContext * rwc, FridaInjectionDetails * details, GError ** error)
{
  gpointer code;
  guint code_size;
  GumModule * kernel32;
  SIZE_T page_size, alloc_size;
  DWORD old_protect;

  gum_init ();

  code = gum_alloc_n_pages (1, GUM_PAGE_RWX); /* Executable so debugger can be used to inspect code */
  code_size = frida_remote_worker_context_emit_payload (rwc, code);

  memset (rwc, 0, sizeof (FridaRemoteWorkerContext));

  kernel32 = gum_process_find_module_by_name ("kernel32.dll");
  gum_module_enumerate_exports (kernel32, frida_remote_worker_context_collect_kernel32_export, rwc);
  g_object_unref (kernel32);
  if (!frida_remote_worker_context_has_resolved_all_kernel32_functions (rwc))
    goto failed_to_resolve_kernel32_functions;

  StringCbCopyW (rwc->dll_path, sizeof (rwc->dll_path), details->dll_path);
  StringCbCopyA (rwc->entrypoint_name, sizeof (rwc->entrypoint_name), details->entrypoint_name);
  StringCbCopyA (rwc->entrypoint_data, sizeof (rwc->entrypoint_data), details->entrypoint_data);

  page_size = gum_query_page_size ();
  g_assert (code_size <= page_size);

  alloc_size = page_size + sizeof (FridaRemoteWorkerContext);
  rwc->entrypoint = VirtualAllocEx (details->process_handle, NULL, alloc_size, MEM_COMMIT, PAGE_READWRITE);
  if (rwc->entrypoint == NULL)
    goto virtual_alloc_ex_failed;

  if (!WriteProcessMemory (details->process_handle, rwc->entrypoint, code, code_size, NULL))
    goto write_process_memory_failed;

  rwc->argument = GSIZE_TO_POINTER (GPOINTER_TO_SIZE (rwc->entrypoint) + page_size);
  if (!WriteProcessMemory (details->process_handle, rwc->argument, rwc, sizeof (FridaRemoteWorkerContext), NULL))
    goto write_process_memory_failed;

  if (!VirtualProtectEx (details->process_handle, rwc->entrypoint, page_size, PAGE_EXECUTE_READ, &old_protect))
    goto virtual_protect_ex_failed;

  gum_free_pages (code);
  return TRUE;

  /* ERRORS */
failed_to_resolve_kernel32_functions:
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_NOT_SUPPORTED,
        "Unexpected error while resolving kernel32 functions");
    goto error_common;
  }
virtual_alloc_ex_failed:
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_NOT_SUPPORTED,
        "Unexpected error allocating memory in target process (VirtualAllocEx returned 0x%08lx)",
        GetLastError ());
    goto error_common;
  }
write_process_memory_failed:
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_NOT_SUPPORTED,
        "Unexpected error writing to memory in target process (WriteProcessMemory returned 0x%08lx)",
        GetLastError ());
    goto error_common;
  }
virtual_protect_ex_failed:
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_NOT_SUPPORTED,
        "Unexpected error changing memory permission in target process (VirtualProtectEx returned 0x%08lx)",
        GetLastError ());
    goto error_common;
  }
error_common:
  {
    frida_remote_worker_context_destroy (rwc, details);
    gum_free_pages (code);
    return FALSE;
  }
}

#define EMIT_ARM64_LOAD(reg, field) \
    gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_##reg, ARM64_REG_X20, G_STRUCT_OFFSET (FridaRemoteWorkerContext, field))
#define EMIT_ARM64_LOAD_ADDRESS_OF(reg, field) \
    gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_##reg, ARM64_REG_X20, G_STRUCT_OFFSET (FridaRemoteWorkerContext, field))
#define EMIT_ARM64_MOVE(dstreg, srcreg) \
    gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_##dstreg, ARM64_REG_##srcreg)
#define EMIT_ARM64_CALL(reg) \
    gum_arm64_writer_put_blr_reg_no_auth (&cw, ARM64_REG_##reg)

static gsize
frida_remote_worker_context_emit_stealth_stub (gpointer remote_view, guint32 ep_rva, guint8 * code)
{
  gsize code_size = 0;
#if defined (_M_X64) || defined (__x86_64__)
  GumX86Writer cw;
  gum_x86_writer_init (&cw, code);

  /* sub rsp, 0x88 */
  gum_x86_writer_put_sub_reg_imm (&cw, GUM_X86_RSP, 0x88);

  /* mov [rsp+...], reg */
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw, GUM_X86_RSP, 0x20, GUM_X86_RCX);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw, GUM_X86_RSP, 0x28, GUM_X86_RDX);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw, GUM_X86_RSP, 0x30, GUM_X86_R8);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw, GUM_X86_RSP, 0x38, GUM_X86_R9);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw, GUM_X86_RSP, 0x40, GUM_X86_RAX);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw, GUM_X86_RSP, 0x48, GUM_X86_RBX);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw, GUM_X86_RSP, 0x50, GUM_X86_RBP);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw, GUM_X86_RSP, 0x58, GUM_X86_RSI);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw, GUM_X86_RSP, 0x60, GUM_X86_RDI);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw, GUM_X86_RSP, 0x68, GUM_X86_R12);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw, GUM_X86_RSP, 0x70, GUM_X86_R13);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw, GUM_X86_RSP, 0x78, GUM_X86_R14);
  
  gum_x86_writer_put_pushfx (&cw);

  /* call DllMain */
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_RCX, (guintptr) remote_view);
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EDX, 1); /* DLL_PROCESS_ATTACH */
  gum_x86_writer_put_xor_reg_reg (&cw, GUM_X86_R8D, GUM_X86_R8D);
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_RAX, (guintptr) remote_view + ep_rva);
  gum_x86_writer_put_call_reg (&cw, GUM_X86_RAX);

  /* restore registers */
  gum_x86_writer_put_popfx (&cw);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_R15, GUM_X86_RSP, 0x78); /* R14 slot goes to R15? Following original stub mechanics */
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_R14, GUM_X86_RSP, 0x78);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_R13, GUM_X86_RSP, 0x70);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_R12, GUM_X86_RSP, 0x68);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_RDI, GUM_X86_RSP, 0x60);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_RSI, GUM_X86_RSP, 0x58);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_RBP, GUM_X86_RSP, 0x50);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_RBX, GUM_X86_RSP, 0x48);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_RAX, GUM_X86_RSP, 0x40);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_R9,  GUM_X86_RSP, 0x38);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_R8,  GUM_X86_RSP, 0x30);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_RDX, GUM_X86_RSP, 0x28);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_RCX, GUM_X86_RSP, 0x20);

  gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_RSP, 0x88);

  /* The jmp to continuation - we just write a dummy pointer which we patch later */
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_RAX, 0ULL);
  gum_x86_writer_put_jmp_reg (&cw, GUM_X86_RAX);

  gum_x86_writer_flush (&cw);
  code_size = gum_x86_writer_offset (&cw);
  gum_x86_writer_clear (&cw);
#elif defined (_M_IX86) || defined (__i386__)
  GumX86Writer cw;
  gum_x86_writer_init (&cw, code);
  /* 32-bit not implemented yet */
  gum_x86_writer_put_breakpoint (&cw);
  gum_x86_writer_flush (&cw);
  code_size = gum_x86_writer_offset (&cw);
  gum_x86_writer_clear (&cw);
#elif defined (HAVE_ARM64)
  GumArm64Writer cw;
  gum_arm64_writer_init (&cw, code);

  /* Save all GP registers. BTI args: X0-X7 are passed through. */
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X0, ARM64_REG_X1);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X2, ARM64_REG_X3);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X4, ARM64_REG_X5);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X6, ARM64_REG_X7);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X8, ARM64_REG_X9);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X10, ARM64_REG_X11);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X12, ARM64_REG_X13);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X14, ARM64_REG_X15);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X16, ARM64_REG_X17);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X18, ARM64_REG_X19);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X20, ARM64_REG_X21);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X22, ARM64_REG_X23);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X24, ARM64_REG_X25);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X26, ARM64_REG_X27);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X28, ARM64_REG_FP);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_LR, ARM64_REG_NZCV); /* NZCV instead of flags */

  /* call DllMain(remote_view, DLL_PROCESS_ATTACH, 0) */
  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X0, (guintptr) remote_view);
  gum_arm64_writer_put_mov_reg_u64 (&cw, ARM64_REG_X1, 1);
  gum_arm64_writer_put_mov_reg_u64 (&cw, ARM64_REG_X2, 0);

  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X8, (guintptr) remote_view + ep_rva);
  gum_arm64_writer_put_blr_reg_no_auth (&cw, ARM64_REG_X8);

  /* Restore */
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_LR, ARM64_REG_NZCV);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X28, ARM64_REG_FP);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X26, ARM64_REG_X27);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X24, ARM64_REG_X25);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X22, ARM64_REG_X23);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X20, ARM64_REG_X21);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X18, ARM64_REG_X19);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X16, ARM64_REG_X17);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X14, ARM64_REG_X15);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X12, ARM64_REG_X13);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X10, ARM64_REG_X11);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X8, ARM64_REG_X9);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X6, ARM64_REG_X7);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X4, ARM64_REG_X5);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X2, ARM64_REG_X3);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X0, ARM64_REG_X1);

  /* Continue to BTI original target. We just do a branch register which is patched later. */
  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X8, 0ULL);
  gum_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X8);

  gum_arm64_writer_flush (&cw);
  code_size = gum_arm64_writer_offset (&cw);
  gum_arm64_writer_clear (&cw);
#endif
  return code_size;
}

static gsize
frida_remote_worker_context_emit_payload (FridaRemoteWorkerContext * rwc, gpointer code)
{
  gsize code_size;
  const gchar * loadlibrary_failed = "loadlibrary_failed";
  const gchar * skip_unload = "skip_unload";
  const gchar * return_result = "return_result";
#ifdef HAVE_ARM64
  GumArm64Writer cw;

  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_SP);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_X20);

  /* x20 = (FridaRemoteWorkerContext *) lpParameter */
  EMIT_ARM64_MOVE (X20, X0);

  /* x19 = LoadLibrary (x20->dll_path) */
  EMIT_ARM64_LOAD_ADDRESS_OF (X0, dll_path);
  EMIT_ARM64_LOAD (X8, load_library_impl);
  EMIT_ARM64_CALL (X8);
  gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_X0, loadlibrary_failed);
  EMIT_ARM64_MOVE (X19, X0);

  /* x8 = GetProcAddress (x19, x20->entrypoint_name) */
  EMIT_ARM64_MOVE (X0, X19);
  EMIT_ARM64_LOAD_ADDRESS_OF (X1, entrypoint_name);
  EMIT_ARM64_LOAD (X8, get_proc_address_impl);
  EMIT_ARM64_CALL (X8);
  EMIT_ARM64_MOVE (X8, X0);

  /* x8 (x20->entrypoint_data, &x20->stay_resident, NULL) */
  EMIT_ARM64_LOAD_ADDRESS_OF (X0, entrypoint_data);
  EMIT_ARM64_LOAD_ADDRESS_OF (X1, stay_resident);
  EMIT_ARM64_MOVE (X2, XZR);
  EMIT_ARM64_CALL (X8);

  /* if (!x20->stay_resident) { */
  EMIT_ARM64_LOAD (X0, stay_resident);
  gum_arm64_writer_put_cbnz_reg_label (&cw, ARM64_REG_X0, skip_unload);

  /* FreeLibrary (xsi) */
  EMIT_ARM64_MOVE (X0, X19);
  EMIT_ARM64_LOAD (X8, free_library_impl);
  EMIT_ARM64_CALL (X8);

  /* } */
  gum_arm64_writer_put_label (&cw, skip_unload);

  /* result = ERROR_SUCCESS */
  EMIT_ARM64_MOVE (X0, XZR);
  gum_arm64_writer_put_b_label (&cw, return_result);

  gum_arm64_writer_put_label (&cw, loadlibrary_failed);
  /* result = GetLastError() */
  EMIT_ARM64_LOAD (X8, get_last_error_impl);
  EMIT_ARM64_CALL (X8);

  gum_arm64_writer_put_label (&cw, return_result);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_X20);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  code_size = gum_arm64_writer_offset (&cw);
  gum_arm64_writer_clear (&cw);
#else
  GumX86Writer cw;

  gum_x86_writer_init (&cw, code);

  /* Will clobber these */
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XSI);
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XDI); /* Alignment padding */

  /* xbx = (FridaRemoteWorkerContext *) lpParameter */
#if GLIB_SIZEOF_VOID_P == 4
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_EBX, GUM_X86_ESP, (3 + 1) * sizeof (gpointer));
#else
  gum_x86_writer_put_mov_reg_reg (&cw, GUM_X86_RBX, GUM_X86_RCX);
#endif

  /* xsi = LoadLibrary (xbx->dll_path) */
  gum_x86_writer_put_lea_reg_reg_offset (&cw, GUM_X86_XCX,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, dll_path));
  gum_x86_writer_put_call_reg_offset_ptr_with_arguments (&cw, GUM_CALL_SYSAPI,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, load_library_impl),
      1,
      GUM_ARG_REGISTER, GUM_X86_XCX);
  gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_XAX, GUM_X86_XAX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JE, loadlibrary_failed, GUM_UNLIKELY);
  gum_x86_writer_put_mov_reg_reg (&cw, GUM_X86_XSI, GUM_X86_XAX);

  /* xax = GetProcAddress (xsi, xbx->entrypoint_name) */
  gum_x86_writer_put_lea_reg_reg_offset (&cw, GUM_X86_XDX,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, entrypoint_name));
  gum_x86_writer_put_call_reg_offset_ptr_with_arguments (&cw, GUM_CALL_SYSAPI,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, get_proc_address_impl),
      2,
      GUM_ARG_REGISTER, GUM_X86_XSI,
      GUM_ARG_REGISTER, GUM_X86_XDX);

  /* xax (xbx->entrypoint_data, &xbx->stay_resident, NULL) */
  gum_x86_writer_put_lea_reg_reg_offset (&cw, GUM_X86_XCX,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, entrypoint_data));
  gum_x86_writer_put_lea_reg_reg_offset (&cw, GUM_X86_XDX,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, stay_resident));
  gum_x86_writer_put_call_reg_with_arguments (&cw, GUM_CALL_CAPI, GUM_X86_XAX,
      3,
      GUM_ARG_REGISTER, GUM_X86_XCX,
      GUM_ARG_REGISTER, GUM_X86_XDX,
      GUM_ARG_ADDRESS, GUM_ADDRESS (0));

  /* if (!xbx->stay_resident) { */
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_EAX,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, stay_resident));
  gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_jcc_short_label (&cw, X86_INS_JNE, skip_unload, GUM_NO_HINT);

  /* FreeLibrary (xsi) */
  gum_x86_writer_put_call_reg_offset_ptr_with_arguments (&cw, GUM_CALL_SYSAPI,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, free_library_impl),
      1,
      GUM_ARG_REGISTER, GUM_X86_XSI);

  /* } */
  gum_x86_writer_put_label (&cw, skip_unload);

  /* result = ERROR_SUCCESS */
  gum_x86_writer_put_xor_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_jmp_short_label (&cw, return_result);

  gum_x86_writer_put_label (&cw, loadlibrary_failed);
  /* result = GetLastError() */
  gum_x86_writer_put_call_reg_offset_ptr_with_arguments (&cw, GUM_CALL_SYSAPI,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, get_last_error_impl),
      0);

  gum_x86_writer_put_label (&cw, return_result);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XDI);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XSI);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_flush (&cw);
  code_size = gum_x86_writer_offset (&cw);
  gum_x86_writer_clear (&cw);
#endif

  return code_size;
}

static void
frida_remote_worker_context_destroy (FridaRemoteWorkerContext * rwc, FridaInjectionDetails * details)
{
  if (rwc->entrypoint != NULL)
  {
    VirtualFreeEx (details->process_handle, rwc->entrypoint, 0, MEM_RELEASE);
    rwc->entrypoint = NULL;
  }
}

static gboolean
frida_remote_worker_context_has_resolved_all_kernel32_functions (const FridaRemoteWorkerContext * rwc)
{
  return (rwc->load_library_impl != NULL) && (rwc->get_proc_address_impl != NULL) &&
      (rwc->free_library_impl != NULL) && (rwc->virtual_free_impl != NULL);
}

static gboolean
frida_remote_worker_context_collect_kernel32_export (const GumExportDetails * details, gpointer user_data)
{
  FridaRemoteWorkerContext * rwc = user_data;

  if (details->type != GUM_EXPORT_FUNCTION)
    return TRUE;

  if (strcmp (details->name, "LoadLibraryW") == 0)
    rwc->load_library_impl = GSIZE_TO_POINTER (details->address);
  else if (strcmp (details->name, "GetProcAddress") == 0)
    rwc->get_proc_address_impl = GSIZE_TO_POINTER (details->address);
  else if (strcmp (details->name, "FreeLibrary") == 0)
    rwc->free_library_impl = GSIZE_TO_POINTER (details->address);
  else if (strcmp (details->name, "VirtualFree") == 0)
    rwc->virtual_free_impl = GSIZE_TO_POINTER (details->address);
  else if (strcmp (details->name, "GetLastError") == 0)
    rwc->get_last_error_impl = GSIZE_TO_POINTER (details->address);

  return TRUE;
}

static gboolean
frida_file_exists_and_is_readable (const WCHAR * filename)
{
  HANDLE file;

  file = CreateFileW (filename, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
    NULL, OPEN_EXISTING, 0, NULL);
  if (file == INVALID_HANDLE_VALUE)
    return FALSE;
  CloseHandle (file);

  return TRUE;
}
