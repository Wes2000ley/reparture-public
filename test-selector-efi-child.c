#include <efi.h>
#include <efilib.h>

static EFI_GUID test_guid = {
    0x8f53c6ca, 0x9193, 0x45a1, {0x90, 0xca, 0x4b, 0x35, 0x13, 0x44, 0xf0, 0x71}
};
static EFI_GUID context_guid = {
    0x95a2f7d6, 0x96a7, 0x4a9f, {0xb9, 0xb6, 0x24, 0x17, 0x58, 0x7c, 0x10, 0x22}
};
static EFI_GUID loaded_image_guid = LOADED_IMAGE_PROTOCOL;
static EFI_GUID simple_fs_guid = SIMPLE_FILE_SYSTEM_PROTOCOL;

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image_handle, EFI_SYSTEM_TABLE *system_table)
{
    static CHAR16 name[] = L"RepartTestChild";
    static CHAR16 context_name[] = L"RepartChildDeviceContext";
    static UINT8 value = 1;
    EFI_LOADED_IMAGE *loaded = NULL;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *filesystem = NULL;
    EFI_FILE_PROTOCOL *root = NULL;
    EFI_STATUS status;

    InitializeLib(image_handle, system_table);
    status = uefi_call_wrapper(BS->HandleProtocol, 3, image_handle,
                               &loaded_image_guid, (VOID **)&loaded);
    if (EFI_ERROR(status) || !loaded || !loaded->DeviceHandle)
        return EFI_ERROR(status) ? status : EFI_UNSUPPORTED;
    status = uefi_call_wrapper(BS->HandleProtocol, 3, loaded->DeviceHandle,
                               &simple_fs_guid, (VOID **)&filesystem);
    if (EFI_ERROR(status) || !filesystem || !filesystem->OpenVolume)
        return EFI_ERROR(status) ? status : EFI_UNSUPPORTED;
    status = uefi_call_wrapper(filesystem->OpenVolume, 2, filesystem, &root);
    if (EFI_ERROR(status) || !root || !root->Close)
        return EFI_ERROR(status) ? status : EFI_UNSUPPORTED;
    status = uefi_call_wrapper(root->Close, 1, root);
    if (EFI_ERROR(status))
        return status;
    status = uefi_call_wrapper(RT->SetVariable, 5, name, &test_guid,
                               EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS |
                               EFI_VARIABLE_RUNTIME_ACCESS, sizeof(value), &value);
    if (EFI_ERROR(status))
        return status;
    status = uefi_call_wrapper(RT->SetVariable, 5, context_name, &context_guid,
                               EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS |
                               EFI_VARIABLE_RUNTIME_ACCESS, sizeof(value), &value);
    Print(L"repart-test: child entered with filesystem device context, SetVariable=0x%lx\r\n",
          status);
    return status;
}
