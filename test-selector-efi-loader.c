#include <efi.h>
#include <efilib.h>

static EFI_GUID global_variable_guid = EFI_GLOBAL_VARIABLE;
static EFI_GUID test_guid = {
    0x8f53c6ca, 0x9193, 0x45a1, {0x90, 0xca, 0x4b, 0x35, 0x13, 0x44, 0xf0, 0x71}
};
static EFI_GUID loaded_image_guid = LOADED_IMAGE_PROTOCOL;
static CHAR16 rewrite_name[] = L"RepartTestRewrite";
static CHAR16 original_name[] = L"Boot000A";
static CHAR16 relocated_name[] = L"Boot000B";
static CHAR16 duplicate_name[] = L"Boot000C";
static CHAR16 recycled_source_name[] = L"Boot0003";
static CHAR16 boot_order_name[] = L"BootOrder";
static CHAR16 boot_order_before_name[] = L"RepartTestBootOrderBefore";
static CHAR16 selector_path[] = L"\\EFI\\repart\\repart.efi";

static EFI_STATUS read_option(const CHAR16 *name, UINT32 *attributes, UINT8 **option,
                              UINTN *option_size)
{
    EFI_STATUS status;

    *option_size = 0;
    status = uefi_call_wrapper(RT->GetVariable, 5, (CHAR16 *)name,
                               &global_variable_guid, attributes, option_size, NULL);
    if (status != EFI_BUFFER_TOO_SMALL)
        return status;
    status = uefi_call_wrapper(BS->AllocatePool, 3, EfiLoaderData, *option_size, option);
    if (EFI_ERROR(status))
        return status;
    status = uefi_call_wrapper(RT->GetVariable, 5, (CHAR16 *)name,
                               &global_variable_guid, attributes, option_size, *option);
    if (EFI_ERROR(status)) {
        uefi_call_wrapper(BS->FreePool, 1, *option);
        *option = NULL;
    }
    return status;
}

static EFI_STATUS write_option(const CHAR16 *name, UINT32 attributes,
                               UINTN option_size, const UINT8 *option)
{
    return uefi_call_wrapper(RT->SetVariable, 5, (CHAR16 *)name,
                             &global_variable_guid, attributes, option_size, (VOID *)option);
}

static EFI_STATUS delete_option(const CHAR16 *name)
{
    return uefi_call_wrapper(RT->SetVariable, 5, (CHAR16 *)name,
                             &global_variable_guid, 0, 0, NULL);
}

static EFI_STATUS record_boot_order(void)
{
    EFI_STATUS status;
    UINT32 attributes = 0;
    UINTN size = 0;
    UINT8 *data = NULL;

    status = uefi_call_wrapper(RT->GetVariable, 5, boot_order_name,
                               &global_variable_guid, &attributes, &size, NULL);
    if (status != EFI_BUFFER_TOO_SMALL)
        return status;
    status = uefi_call_wrapper(BS->AllocatePool, 3, EfiLoaderData, size, (VOID **)&data);
    if (EFI_ERROR(status))
        return status;
    status = uefi_call_wrapper(RT->GetVariable, 5, boot_order_name,
                               &global_variable_guid, &attributes, &size, data);
    if (!EFI_ERROR(status))
        status = uefi_call_wrapper(RT->SetVariable, 5, boot_order_before_name, &test_guid,
                                   EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS |
                                   EFI_VARIABLE_RUNTIME_ACCESS, size, data);
    uefi_call_wrapper(BS->FreePool, 1, data);
    return status;
}

static EFI_STATUS rewrite_options(UINT8 mode)
{
    EFI_STATUS status;
    UINT32 original_attributes = 0;
    UINT32 recycled_attributes = 0;
    UINT8 *original = NULL;
    UINT8 *recycled = NULL;
    UINTN original_size = 0;
    UINTN recycled_size = 0;

    if (mode == 0)
        return EFI_SUCCESS;
    if (mode == 3) {
        status = delete_option(original_name);
        Print(L"repart-test-loader: delete Boot000A status=0x%lx\r\n", status);
        return status;
    }
    if (mode != 1 && mode != 2)
        return EFI_INVALID_PARAMETER;

    status = read_option(original_name, &original_attributes, &original, &original_size);
    if (EFI_ERROR(status)) {
        Print(L"repart-test-loader: read Boot000A failed (0x%lx)\r\n", status);
        return status;
    }
    status = write_option(relocated_name, original_attributes, original_size, original);
    Print(L"repart-test-loader: write Boot000B status=0x%lx\r\n", status);
    if (EFI_ERROR(status))
        goto done;
    if (mode == 2) {
        status = write_option(duplicate_name, original_attributes, original_size, original);
        Print(L"repart-test-loader: write Boot000C status=0x%lx\r\n", status);
        if (EFI_ERROR(status))
            goto done;
    }
    if (mode == 1) {
        status = read_option(recycled_source_name, &recycled_attributes,
                             &recycled, &recycled_size);
        if (EFI_ERROR(status)) {
            Print(L"repart-test-loader: read recycled Boot0003 failed (0x%lx)\r\n", status);
            goto done;
        }
        status = write_option(original_name, recycled_attributes, recycled_size, recycled);
        Print(L"repart-test-loader: reuse Boot000A with Boot0003 status=0x%lx\r\n", status);
    } else {
        status = delete_option(original_name);
        Print(L"repart-test-loader: delete ambiguous Boot000A status=0x%lx\r\n", status);
    }

done:
    if (recycled)
        uefi_call_wrapper(BS->FreePool, 1, recycled);
    if (original)
        uefi_call_wrapper(BS->FreePool, 1, original);
    return status;
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image_handle, EFI_SYSTEM_TABLE *system_table)
{
    EFI_STATUS status;
    EFI_LOADED_IMAGE *loaded = NULL;
    EFI_DEVICE_PATH *device_path = NULL;
    EFI_HANDLE selector = NULL;
    UINT8 mode = 0;
    UINTN mode_size = sizeof(mode);
    UINT32 mode_attributes = 0;
    UINTN exit_data_size = 0;
    CHAR16 *exit_data = NULL;

    InitializeLib(image_handle, system_table);
    status = uefi_call_wrapper(RT->GetVariable, 5, rewrite_name, &test_guid,
                               &mode_attributes, &mode_size, &mode);
    if (status == EFI_NOT_FOUND) {
        mode = 0;
    } else if (EFI_ERROR(status) || mode_size != sizeof(mode)) {
        return EFI_ERROR(status) ? status : EFI_COMPROMISED_DATA;
    }
    Print(L"repart-test-loader: rewrite mode=%u\r\n", mode);
    status = uefi_call_wrapper(RT->SetVariable, 5, rewrite_name, &test_guid, 0, 0, NULL);
    if (EFI_ERROR(status) && status != EFI_NOT_FOUND) {
        Print(L"repart-test-loader: delete rewrite mode failed (0x%lx)\r\n", status);
        return status;
    }
    status = rewrite_options(mode);
    if (EFI_ERROR(status))
        return status;
    status = record_boot_order();
    if (EFI_ERROR(status))
        return status;

    status = uefi_call_wrapper(BS->HandleProtocol, 3, image_handle,
                               &loaded_image_guid, (VOID **)&loaded);
    if (EFI_ERROR(status) || !loaded || !loaded->DeviceHandle)
        return EFI_ERROR(status) ? status : EFI_UNSUPPORTED;
    device_path = FileDevicePath(loaded->DeviceHandle, selector_path);
    if (!device_path)
        return EFI_OUT_OF_RESOURCES;
    status = uefi_call_wrapper(BS->LoadImage, 6, FALSE, image_handle, device_path,
                               NULL, 0, &selector);
    uefi_call_wrapper(BS->FreePool, 1, device_path);
    if (EFI_ERROR(status))
        return status;
    status = uefi_call_wrapper(BS->StartImage, 3, selector, &exit_data_size, &exit_data);
    if (exit_data)
        uefi_call_wrapper(BS->FreePool, 1, exit_data);
    return status;
}
