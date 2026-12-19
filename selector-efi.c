/*
 * Small UEFI recovery selector.
 *
 * The boot decision and payload digest are generated into this PE image. The
 * firmware loads the image under its normal Secure Boot policy. It then reads
 * the two journal copies from its own ESP and loads the exact byte sequence of
 * a matching maintenance EFI image. Secure Boot validates that child PE when
 * LoadImage is called.
 */
#include <efi.h>
#include <efilib.h>

#ifndef REPART_TRANSACTION
#error REPART_TRANSACTION must be a 32-character lowercase transaction ID
#endif
#ifndef REPART_IMAGE_SHA256
#error REPART_IMAGE_SHA256 must pin the maintenance image
#endif
#ifndef REPART_IMAGE_SOURCE
#error REPART_IMAGE_SOURCE must be local or ipxe
#endif
#ifndef REPART_ORIGINAL_ORDER
#error REPART_ORIGINAL_ORDER must preserve the original firmware BootOrder
#endif
#ifndef REPART_ORIGINAL_ENTRY
#error REPART_ORIGINAL_ENTRY must identify the required production EFI option
#endif
#ifndef REPART_ORIGINAL_DIGESTS
#error REPART_ORIGINAL_DIGESTS must bind saved EFI option numbers to LoadOption digests
#endif

#define EFI_JOURNAL_BYTES 4096U
#define EFI_IMAGE_LIMIT (256ULL * 1024ULL * 1024ULL)
#define HOLD_INTERVAL_100NS (5ULL * 1000ULL * 1000ULL * 10ULL)
#define EFI_BOOT_OPTION_LIMIT 64U
#define EFI_BOOT_VARIABLE_NAME_CAPACITY 256U
#define EFI_BOOT_VARIABLE_DATA_LIMIT (1024U * 1024U)

static EFI_GUID loaded_image_guid = LOADED_IMAGE_PROTOCOL;
static EFI_GUID simple_fs_guid = SIMPLE_FILE_SYSTEM_PROTOCOL;
static EFI_GUID global_variable_guid = EFI_GLOBAL_VARIABLE;

/* Adapted from Brad Conte's B-Con/crypto-algorithms sha256.c
 * (https://github.com/B-Con/crypto-algorithms/blob/master/sha256.c). Its
 * README releases the code into the public domain. This version uses EFI
 * types and ZeroMem, and widens byte shifts before combining words.
 */
#define SHA256_CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define SHA256_MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define SHA256_ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define SHA256_EP0(x) (SHA256_ROTR((x), 2) ^ SHA256_ROTR((x), 13) ^ SHA256_ROTR((x), 22))
#define SHA256_EP1(x) (SHA256_ROTR((x), 6) ^ SHA256_ROTR((x), 11) ^ SHA256_ROTR((x), 25))
#define SHA256_SIG0(x) (SHA256_ROTR((x), 7) ^ SHA256_ROTR((x), 18) ^ ((x) >> 3))
#define SHA256_SIG1(x) (SHA256_ROTR((x), 17) ^ SHA256_ROTR((x), 19) ^ ((x) >> 10))

struct sha256_context {
    UINT8 data[64];
    UINTN data_bytes;
    UINT64 bit_length;
    UINT32 state[8];
};

static const UINT32 sha256_round_constants[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static VOID sha256_transform(struct sha256_context *context, const UINT8 block[64])
{
    UINT32 words[64];
    UINT32 a, b, c, d, e, f, g, h, t1, t2;
    UINTN i, j;

    for (i = 0, j = 0; i < 16; i++, j += 4)
        words[i] = ((UINT32)block[j] << 24) | ((UINT32)block[j + 1] << 16) |
                   ((UINT32)block[j + 2] << 8) | (UINT32)block[j + 3];
    for (; i < 64; i++)
        words[i] = SHA256_SIG1(words[i - 2]) + words[i - 7] +
                    SHA256_SIG0(words[i - 15]) + words[i - 16];

    a = context->state[0];
    b = context->state[1];
    c = context->state[2];
    d = context->state[3];
    e = context->state[4];
    f = context->state[5];
    g = context->state[6];
    h = context->state[7];
    for (i = 0; i < 64; i++) {
        t1 = h + SHA256_EP1(e) + SHA256_CH(e, f, g) + sha256_round_constants[i] + words[i];
        t2 = SHA256_EP0(a) + SHA256_MAJ(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    context->state[0] += a;
    context->state[1] += b;
    context->state[2] += c;
    context->state[3] += d;
    context->state[4] += e;
    context->state[5] += f;
    context->state[6] += g;
    context->state[7] += h;
}

static VOID sha256_init(struct sha256_context *context)
{
    context->data_bytes = 0;
    context->bit_length = 0;
    context->state[0] = 0x6a09e667;
    context->state[1] = 0xbb67ae85;
    context->state[2] = 0x3c6ef372;
    context->state[3] = 0xa54ff53a;
    context->state[4] = 0x510e527f;
    context->state[5] = 0x9b05688c;
    context->state[6] = 0x1f83d9ab;
    context->state[7] = 0x5be0cd19;
}

static VOID sha256_update(struct sha256_context *context, const UINT8 *data, UINTN bytes)
{
    UINTN i;

    for (i = 0; i < bytes; i++) {
        context->data[context->data_bytes++] = data[i];
        if (context->data_bytes == sizeof(context->data)) {
            sha256_transform(context, context->data);
            context->bit_length += 512;
            context->data_bytes = 0;
        }
    }
}

static VOID sha256_final(struct sha256_context *context, UINT8 digest[32])
{
    UINTN i = context->data_bytes;

    context->data[i++] = 0x80;
    if (context->data_bytes >= 56) {
        while (i < sizeof(context->data))
            context->data[i++] = 0;
        sha256_transform(context, context->data);
        ZeroMem(context->data, 56);
    } else {
        while (i < 56)
            context->data[i++] = 0;
    }

    context->bit_length += context->data_bytes * 8;
    for (i = 0; i < 8; i++)
        context->data[63 - i] = (UINT8)(context->bit_length >> (i * 8));
    sha256_transform(context, context->data);
    for (i = 0; i < 4; i++) {
        digest[i] = (UINT8)(context->state[0] >> (24 - i * 8));
        digest[i + 4] = (UINT8)(context->state[1] >> (24 - i * 8));
        digest[i + 8] = (UINT8)(context->state[2] >> (24 - i * 8));
        digest[i + 12] = (UINT8)(context->state[3] >> (24 - i * 8));
        digest[i + 16] = (UINT8)(context->state[4] >> (24 - i * 8));
        digest[i + 20] = (UINT8)(context->state[5] >> (24 - i * 8));
        digest[i + 24] = (UINT8)(context->state[6] >> (24 - i * 8));
        digest[i + 28] = (UINT8)(context->state[7] >> (24 - i * 8));
    }
}

static VOID sha256_digest(const UINT8 *data, UINTN bytes, UINT8 digest[32])
{
    struct sha256_context context;

    sha256_init(&context);
    sha256_update(&context, data, bytes);
    sha256_final(&context, digest);
}

static int bytes_equal(const UINT8 *left, const UINT8 *right, UINTN count);

#ifdef REPART_TEST_EVENTS
static EFI_GUID test_event_guid = {
    0x6728114c, 0x6766, 0x4272, {0xb6, 0xc2, 0xfd, 0x5d, 0x9c, 0x42, 0x7f, 0x18}
};

static VOID test_event(const CHAR16 *name)
{
    static UINT8 marker = 1;

    uefi_call_wrapper(RT->SetVariable, 5, (CHAR16 *)name, &test_event_guid,
                      EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS |
                      EFI_VARIABLE_RUNTIME_ACCESS, sizeof(marker), &marker);
    Print(L"repart-test: %s\r\n", (CHAR16 *)name);
}

static int sha256_known_answers(void)
{
    static const UINT8 empty_digest[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
    };
    static const UINT8 abc_digest[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    static const UINT8 long_digest[32] = {
        0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
        0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1,
    };
    static const UINT8 million_a_digest[32] = {
        0xcd, 0xc7, 0x6e, 0x5c, 0x99, 0x14, 0xfb, 0x92, 0x81, 0xa1, 0xc7, 0xe2, 0x84, 0xd7, 0x3e, 0x67,
        0xf1, 0x80, 0x9a, 0x48, 0xa4, 0x97, 0x20, 0x0e, 0x04, 0x6d, 0x39, 0xcc, 0xc7, 0x11, 0x2c, 0xd0,
    };
    static const UINT8 long_message[] =
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    UINT8 digest[32];
    UINT8 a_block[64];
    struct sha256_context context;
    UINTN i;

    sha256_digest(NULL, 0, digest);
    if (!bytes_equal(digest, empty_digest, sizeof(digest)))
        return 0;
    sha256_digest((const UINT8 *)"abc", 3, digest);
    if (!bytes_equal(digest, abc_digest, sizeof(digest)))
        return 0;
    sha256_digest(long_message, sizeof(long_message) - 1, digest);
    if (!bytes_equal(digest, long_digest, sizeof(digest)))
        return 0;

    for (i = 0; i < sizeof(a_block); i++)
        a_block[i] = 'a';
    sha256_init(&context);
    for (i = 0; i < 1000000 / sizeof(a_block); i++)
        sha256_update(&context, a_block, sizeof(a_block));
    sha256_final(&context, digest);
    return bytes_equal(digest, million_a_digest, sizeof(digest));
}
#else
#define test_event(name) ((void)0)
#endif

static const CHAR16 slot0_path[] = L"\\EFI\\repart\\slot0.env";
static const CHAR16 slot1_path[] = L"\\EFI\\repart\\slot1.env";

#if REPART_IMAGE_SOURCE == 1
static const CHAR16 recovery_path[] = L"\\EFI\\repart\\ipxe.efi";
#else
static const CHAR16 recovery_path[] = L"\\repart\\" REPART_TRANSACTION L"\\maintenance.efi";
#endif

enum boot_state {
    BOOT_STATE_INVALID,
    BOOT_STATE_SAFE,
    BOOT_STATE_RECOVERY,
    BOOT_STATE_CANDIDATE,
    BOOT_STATE_PRODUCTION,
};

struct efi_journal {
    enum boot_state state;
    UINT8 slot[2][EFI_JOURNAL_BYTES];
};

struct saved_boot_option {
    UINT16 number;
    UINT16 live_number;
    UINTN matches;
    UINT8 digest[32];
    BOOLEAN has_digest;
};

struct efi_file_image {
    EFI_HANDLE device;
    EFI_FILE_PROTOCOL *root;
    EFI_FILE_PROTOCOL *file;
    UINT8 *data;
    UINTN bytes;
};

static int bytes_equal(const UINT8 *left, const UINT8 *right, UINTN count)
{
    UINTN i;

    for (i = 0; i < count; i++)
        if (left[i] != right[i])
            return 0;
    return 1;
}

static int parse_hex_nibble(UINT8 byte, UINT8 *nibble)
{
    if (byte >= '0' && byte <= '9')
        *nibble = byte - '0';
    else if (byte >= 'a' && byte <= 'f')
        *nibble = byte - 'a' + 10;
    else if (byte >= 'A' && byte <= 'F')
        *nibble = byte - 'A' + 10;
    else
        return 0;
    return 1;
}

static int parse_boot_number(const char *text, UINT16 *number)
{
    UINT16 value = 0;
    UINTN i;

    for (i = 0; i < 4; i++) {
        UINT8 nibble;

        if (!parse_hex_nibble((UINT8)text[i], &nibble))
            return 0;
        value = (UINT16)((value << 4) | nibble);
    }
    *number = value;
    return 1;
}

static int boot_number_from_name(const CHAR16 *name, UINT16 *number)
{
    char digits[5];
    UINTN i;

    if (name[0] != L'B' || name[1] != L'o' || name[2] != L'o' || name[3] != L't' ||
        name[8] != L'\0')
        return 0;
    for (i = 0; i < 4; i++) {
        if (name[i + 4] > 0x7f)
            return 0;
        digits[i] = (char)name[i + 4];
    }
    digits[4] = '\0';
    return parse_boot_number(digits, number);
}

static EFI_STATUS parse_saved_boot_options(struct saved_boot_option *options, UINTN *option_count,
                                           UINTN *original_index)
{
    const char *order = REPART_ORIGINAL_ORDER;
    const char *digests = REPART_ORIGINAL_DIGESTS;
    const UINTN order_size = sizeof(REPART_ORIGINAL_ORDER) - 1;
    const UINTN digests_size = sizeof(REPART_ORIGINAL_DIGESTS) - 1;
    UINT16 original_number;
    UINTN i = 0, count = 0, digest_offset = 0;

    if (sizeof(REPART_ORIGINAL_ENTRY) != 5 ||
        !parse_boot_number(REPART_ORIGINAL_ENTRY, &original_number))
        return EFI_COMPROMISED_DATA;
    while (i < order_size) {
        UINT16 number;
        UINTN previous;

        if (count == EFI_BOOT_OPTION_LIMIT || i + 4 > order_size ||
            !parse_boot_number(order + i, &number))
            return EFI_COMPROMISED_DATA;
        for (previous = 0; previous < count; previous++)
            if (options[previous].number == number)
                return EFI_COMPROMISED_DATA;
        options[count].number = number;
        options[count].live_number = 0;
        options[count].matches = 0;
        options[count].has_digest = FALSE;
        ZeroMem(options[count].digest, sizeof(options[count].digest));
        count++;
        i += 4;
        if (i < order_size) {
            if (order[i++] != ',')
                return EFI_COMPROMISED_DATA;
            if (i == order_size)
                return EFI_COMPROMISED_DATA;
        }
    }
    if (!count)
        return EFI_COMPROMISED_DATA;

    *original_index = (UINTN)-1;
    for (i = 0; i < count; i++)
        if (options[i].number == original_number)
            *original_index = i;
    if (*original_index == (UINTN)-1)
        return EFI_COMPROMISED_DATA;

    while (digest_offset < digests_size) {
        UINT16 number;
        UINTN index, target = (UINTN)-1;
        UINTN digit;

        if (digests_size - digest_offset < 69 ||
            !parse_boot_number(digests + digest_offset, &number) ||
            digests[digest_offset + 4] != ':')
            return EFI_COMPROMISED_DATA;
        for (index = 0; index < count; index++)
            if (options[index].number == number)
                target = index;
        if (target == (UINTN)-1 || options[target].has_digest)
            return EFI_COMPROMISED_DATA;
        for (digit = 0; digit < 32; digit++) {
            UINT8 high, low;

            if (!parse_hex_nibble((UINT8)digests[digest_offset + 5 + digit * 2], &high) ||
                !parse_hex_nibble((UINT8)digests[digest_offset + 6 + digit * 2], &low))
                return EFI_COMPROMISED_DATA;
            options[target].digest[digit] = (UINT8)((high << 4) | low);
        }
        options[target].has_digest = TRUE;
        digest_offset += 69;
        if (digest_offset < digests_size) {
            if (digests[digest_offset++] != ',')
                return EFI_COMPROMISED_DATA;
            if (digest_offset == digests_size)
                return EFI_COMPROMISED_DATA;
        }
    }
    if (!options[*original_index].has_digest)
        return EFI_COMPROMISED_DATA;
    *option_count = count;
    return EFI_SUCCESS;
}

static EFI_STATUS match_live_boot_options(struct saved_boot_option *options, UINTN option_count)
{
    CHAR16 variable_name[EFI_BOOT_VARIABLE_NAME_CAPACITY];
    EFI_GUID vendor_guid;
    EFI_STATUS status;
#ifdef REPART_TEST_EVENTS
    UINT16 test_original_number;

    if (!parse_boot_number(REPART_ORIGINAL_ENTRY, &test_original_number))
        return EFI_COMPROMISED_DATA;
#endif

    ZeroMem(variable_name, sizeof(variable_name));
    ZeroMem(&vendor_guid, sizeof(vendor_guid));
    for (;;) {
        UINTN name_size = sizeof(variable_name);
        UINT16 number;
        UINT32 attributes = 0;
        UINTN data_size = 0;
        UINT8 *data = NULL;
        UINT8 attribute_bytes[4];
        UINT8 actual_digest[32];
        struct sha256_context context;
        UINTN i;

        status = uefi_call_wrapper(RT->GetNextVariableName, 3, &name_size, variable_name, &vendor_guid);
        if (status == EFI_NOT_FOUND)
            return EFI_SUCCESS;
        if (status == EFI_BUFFER_TOO_SMALL)
            return EFI_BAD_BUFFER_SIZE;
        if (EFI_ERROR(status))
            return status;
        if (!bytes_equal((const UINT8 *)&vendor_guid, (const UINT8 *)&global_variable_guid,
                         sizeof(EFI_GUID)) ||
            !boot_number_from_name(variable_name, &number))
            continue;

        status = uefi_call_wrapper(RT->GetVariable, 5, variable_name, &vendor_guid, &attributes,
                                   &data_size, NULL);
        if (status == EFI_NOT_FOUND)
            continue;
        if (status != EFI_BUFFER_TOO_SMALL && status != EFI_SUCCESS)
            return status;
        if (data_size > EFI_BOOT_VARIABLE_DATA_LIMIT)
            return EFI_BAD_BUFFER_SIZE;
        if (status == EFI_SUCCESS && data_size)
            return EFI_DEVICE_ERROR;
        if (data_size) {
            data = AllocatePool(data_size);
            if (!data)
                return EFI_OUT_OF_RESOURCES;
            status = uefi_call_wrapper(RT->GetVariable, 5, variable_name, &vendor_guid, &attributes,
                                       &data_size, data);
            if (EFI_ERROR(status)) {
                uefi_call_wrapper(BS->FreePool, 1, data);
                return status;
            }
        }

        attribute_bytes[0] = (UINT8)attributes;
        attribute_bytes[1] = (UINT8)(attributes >> 8);
        attribute_bytes[2] = (UINT8)(attributes >> 16);
        attribute_bytes[3] = (UINT8)(attributes >> 24);
        sha256_init(&context);
        sha256_update(&context, attribute_bytes, sizeof(attribute_bytes));
        sha256_update(&context, data, data_size);
        sha256_final(&context, actual_digest);
#ifdef REPART_TEST_EVENTS
        if (number == test_original_number) {
            test_event(L"RepartTestOriginalNumberSeen");
            for (i = 0; i < option_count; i++)
                if (options[i].number == number && options[i].has_digest &&
                    bytes_equal(actual_digest, options[i].digest, sizeof(actual_digest)))
                    test_event(L"RepartTestOriginalNumberHashMatched");
        }
        for (i = 0; i < option_count; i++)
            if (options[i].number == test_original_number && options[i].has_digest &&
                bytes_equal(actual_digest, options[i].digest, sizeof(actual_digest)))
                test_event(L"RepartTestOriginalHashMatched");
#endif
        if (data)
            uefi_call_wrapper(BS->FreePool, 1, data);

        for (i = 0; i < option_count; i++) {
            if (options[i].has_digest && bytes_equal(actual_digest, options[i].digest, sizeof(actual_digest))) {
                options[i].live_number = number;
                options[i].matches++;
            }
        }
    }
}

static int parse_journal_record(const UINT8 *data, enum boot_state *state)
{
    static const char header[] = "# GRUB Environment Block\nrepart_boot=";
    static const char *states[] = {"-safe\n", "-recovery\n", "-candidate\n", "-production\n"};
    static const char record_key[] = "repart_record=";
    static const char checksum_key[] = "repart_checksum=";
    static const enum boot_state values[] = {
        BOOT_STATE_SAFE,
        BOOT_STATE_RECOVERY,
        BOOT_STATE_CANDIDATE,
        BOOT_STATE_PRODUCTION,
    };
    const UINTN header_size = sizeof(header) - 1;
    const UINTN record_key_size = sizeof(record_key) - 1;
    const UINTN checksum_key_size = sizeof(checksum_key) - 1;
    UINTN tx_size = sizeof(REPART_TRANSACTION) - 1;
    UINTN i, offset, record_end, checksum_offset, digest_offset, padding_offset, state_index;
    enum boot_state parsed_state = BOOT_STATE_INVALID;
    UINT8 expected[32], actual[32];

    if (tx_size != 32 || header_size + tx_size >= EFI_JOURNAL_BYTES)
        return 0;
    for (i = 0; i < tx_size; i++)
        if (!((REPART_TRANSACTION[i] >= '0' && REPART_TRANSACTION[i] <= '9') ||
              (REPART_TRANSACTION[i] >= 'a' && REPART_TRANSACTION[i] <= 'f')))
            return 0;
    if (!bytes_equal(data, (const UINT8 *)header, header_size) ||
        !bytes_equal(data + header_size, (const UINT8 *)REPART_TRANSACTION, tx_size))
        return 0;

    offset = header_size + tx_size;
    for (state_index = 0; state_index < sizeof(values) / sizeof(values[0]); state_index++) {
        UINTN state_size = 0;

        while (states[state_index][state_size])
            state_size++;
        if (offset + state_size <= EFI_JOURNAL_BYTES &&
            bytes_equal(data + offset, (const UINT8 *)states[state_index], state_size)) {
            parsed_state = values[state_index];
            offset += state_size;
            break;
        }
    }
    if (parsed_state == BOOT_STATE_INVALID || offset + record_key_size >= EFI_JOURNAL_BYTES ||
        !bytes_equal(data + offset, (const UINT8 *)record_key, record_key_size))
        return 0;

    offset += record_key_size;
    record_end = offset;
    while (record_end < EFI_JOURNAL_BYTES && data[record_end] != '\n')
        record_end++;
    if (record_end == offset || record_end >= EFI_JOURNAL_BYTES)
        return 0;

    checksum_offset = record_end + 1;
    /* The checksum newline may be the last byte of the slot. Reject only an overrun. */
    if (checksum_offset + checksum_key_size + 65 > EFI_JOURNAL_BYTES ||
        !bytes_equal(data + checksum_offset, (const UINT8 *)checksum_key, checksum_key_size))
        return 0;

    digest_offset = checksum_offset + checksum_key_size;
    for (i = 0; i < 32; i++) {
        UINT8 high = data[digest_offset + i * 2];
        UINT8 low = data[digest_offset + i * 2 + 1];
        UINT8 high_nibble, low_nibble;

        if (high >= '0' && high <= '9')
            high_nibble = high - '0';
        else if (high >= 'a' && high <= 'f')
            high_nibble = high - 'a' + 10;
        else if (high >= 'A' && high <= 'F')
            high_nibble = high - 'A' + 10;
        else
            return 0;

        if (low >= '0' && low <= '9')
            low_nibble = low - '0';
        else if (low >= 'a' && low <= 'f')
            low_nibble = low - 'a' + 10;
        else if (low >= 'A' && low <= 'F')
            low_nibble = low - 'A' + 10;
        else
            return 0;
        expected[i] = (UINT8)((high_nibble << 4) | low_nibble);
    }

    padding_offset = digest_offset + 64;
    if (data[padding_offset] != '\n')
        return 0;
    padding_offset++;
    for (i = padding_offset; i < EFI_JOURNAL_BYTES; i++)
        if (data[i] != '#')
            return 0;

    sha256_digest(data, checksum_offset, actual);
    if (!bytes_equal(expected, actual, sizeof(actual)))
        return 0;

    *state = parsed_state;
    return 1;
}

static EFI_STATUS close_file(EFI_FILE_PROTOCOL **file)
{
    EFI_STATUS status;

    if (!file || !*file)
        return EFI_SUCCESS;
    if (!(*file)->Close) {
        *file = NULL;
        return EFI_UNSUPPORTED;
    }
    status = uefi_call_wrapper((*file)->Close, 1, *file);
    *file = NULL;
    return status;
}

static EFI_STATUS open_file(EFI_FILE_PROTOCOL *root, const CHAR16 *path, EFI_FILE_PROTOCOL **file)
{
    if (!root || !root->Open || !file)
        return EFI_UNSUPPORTED;
    return uefi_call_wrapper(root->Open, 5, root, file, (CHAR16 *)path, EFI_FILE_MODE_READ, 0);
}

static EFI_STATUS read_exact(EFI_FILE_PROTOCOL *file, UINT8 *buffer, UINTN count)
{
    UINTN offset = 0;

    if (!file || !file->Read)
        return EFI_UNSUPPORTED;

    while (offset < count) {
        UINTN length = count - offset;
        EFI_STATUS status = uefi_call_wrapper(file->Read, 3, file, &length, buffer + offset);

        if (EFI_ERROR(status))
            return status;
        if (length == 0)
            return EFI_END_OF_FILE;
        offset += length;
    }
    return EFI_SUCCESS;
}

static EFI_STATUS read_journal_file(EFI_FILE_PROTOCOL *root, const CHAR16 *path, UINT8 *data)
{
    EFI_FILE_PROTOCOL *file = NULL;
    EFI_FILE_INFO *info = NULL;
    EFI_STATUS status = open_file(root, path, &file);
    UINTN info_bytes = 0;

    if (!EFI_ERROR(status)) {
        if (!file || !file->GetInfo) {
            status = EFI_UNSUPPORTED;
        } else {
            status = uefi_call_wrapper(file->GetInfo, 4, file, &GenericFileInfo, &info_bytes, NULL);
            if (status == EFI_BUFFER_TOO_SMALL)
                status = uefi_call_wrapper(BS->AllocatePool, 3, EfiLoaderData, info_bytes, (VOID **)&info);
            else if (!EFI_ERROR(status))
                status = EFI_COMPROMISED_DATA;
            if (!EFI_ERROR(status))
                status = uefi_call_wrapper(file->GetInfo, 4, file, &GenericFileInfo, &info_bytes, info);
            if (!EFI_ERROR(status) && info_bytes >= sizeof(EFI_FILE_INFO) &&
                ((info->Attribute & EFI_FILE_DIRECTORY) || info->FileSize != EFI_JOURNAL_BYTES))
                status = EFI_BAD_BUFFER_SIZE;
            if (!EFI_ERROR(status) && info_bytes < sizeof(EFI_FILE_INFO))
                status = EFI_COMPROMISED_DATA;
            if (!EFI_ERROR(status))
                status = read_exact(file, data, EFI_JOURNAL_BYTES);
        }
    }
    if (info)
        uefi_call_wrapper(BS->FreePool, 1, info);
    if (file) {
        EFI_STATUS close_status = close_file(&file);
        if (!EFI_ERROR(status) && EFI_ERROR(close_status))
            status = close_status;
    }
    return status;
}

static EFI_STATUS read_selector_state(EFI_HANDLE image_handle, struct efi_journal *journal)
{
    EFI_LOADED_IMAGE *loaded = NULL;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *filesystem = NULL;
    EFI_FILE_PROTOCOL *root = NULL;
    EFI_STATUS status, slot_status[2];
    enum boot_state state[2] = {BOOT_STATE_INVALID, BOOT_STATE_INVALID};
    BOOLEAN valid[2] = {FALSE, FALSE};
    UINTN i;

    status = uefi_call_wrapper(BS->HandleProtocol, 3, image_handle, &loaded_image_guid, (VOID **)&loaded);
    if (EFI_ERROR(status) || !loaded || !loaded->DeviceHandle)
        return EFI_ERROR(status) ? status : EFI_NOT_FOUND;
    status = uefi_call_wrapper(BS->HandleProtocol, 3, loaded->DeviceHandle, &simple_fs_guid,
                               (VOID **)&filesystem);
    if (EFI_ERROR(status) || !filesystem)
        return EFI_ERROR(status) ? status : EFI_UNSUPPORTED;
    status = uefi_call_wrapper(filesystem->OpenVolume, 2, filesystem, &root);
    if (EFI_ERROR(status) || !root)
        return EFI_ERROR(status) ? status : EFI_UNSUPPORTED;

    slot_status[0] = read_journal_file(root, slot0_path, journal->slot[0]);
    slot_status[1] = read_journal_file(root, slot1_path, journal->slot[1]);
    close_file(&root);
    for (i = 0; i < 2; i++)
        if (!EFI_ERROR(slot_status[i]))
            valid[i] = parse_journal_record(journal->slot[i], &state[i]);

    if (!valid[0] && !valid[1]) {
        Print(L"repart: neither journal copy is valid (slot0=0x%lx, slot1=0x%lx).\r\n",
              slot_status[0], slot_status[1]);
        return EFI_COMPROMISED_DATA;
    }
    if (valid[0] != valid[1]) {
        journal->state = valid[0] ? state[0] : state[1];
        Print(L"repart: one valid journal copy remains; using its %s state.\r\n",
              journal->state == BOOT_STATE_SAFE ? L"safe" :
              journal->state == BOOT_STATE_RECOVERY ? L"recovery" :
              journal->state == BOOT_STATE_CANDIDATE ? L"candidate" : L"production");
        test_event(L"RepartJournalMirrorRecovered");
        return EFI_SUCCESS;
    }
    if (bytes_equal(journal->slot[0], journal->slot[1], EFI_JOURNAL_BYTES)) {
        journal->state = state[0];
        return EFI_SUCCESS;
    }
    if (state[0] != state[1]) {
        /*
         * Linux updates the older journal slot first. A cut can leave two
         * checksummed records with different boot states. Re-enter maintenance
         * and let the transaction coordinator validate sequence and progress.
         */
        journal->state = BOOT_STATE_RECOVERY;
        Print(L"repart: valid journal copies disagree on boot state; selecting recovery.\r\n");
        test_event(L"RepartJournalConflict");
        return EFI_SUCCESS;
    }

    /* Checkpoint records can differ while remaining in the same safe state. */
    journal->state = state[0];
    Print(L"repart: journal copies contain different checkpoints in one boot state.\r\n");
    test_event(L"RepartJournalCheckpointMismatch");
    return EFI_SUCCESS;
}

static EFI_STATUS get_expected_hash(UINT8 *expected)
{
    UINTN i;
    const char *hex = REPART_IMAGE_SHA256;

    if (sizeof(REPART_IMAGE_SHA256) != 65)
        return EFI_INVALID_PARAMETER;
    for (i = 0; i < 32; i++) {
        char high = hex[i * 2];
        char low = hex[i * 2 + 1];
        UINT8 high_nibble, low_nibble;

        if (high >= '0' && high <= '9')
            high_nibble = high - '0';
        else if (high >= 'a' && high <= 'f')
            high_nibble = high - 'a' + 10;
        else
            return EFI_INVALID_PARAMETER;

        if (low >= '0' && low <= '9')
            low_nibble = low - '0';
        else if (low >= 'a' && low <= 'f')
            low_nibble = low - 'a' + 10;
        else
            return EFI_INVALID_PARAMETER;
        expected[i] = (UINT8)((high_nibble << 4) | low_nibble);
    }
    return EFI_SUCCESS;
}

static EFI_STATUS read_recovery_file(EFI_HANDLE device, const CHAR16 *path, struct efi_file_image *image)
{
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *filesystem = NULL;
    EFI_FILE_INFO *info = NULL;
    EFI_FILE_PROTOCOL *root = NULL;
    EFI_FILE_PROTOCOL *recovery_file = NULL;
    EFI_STATUS status;
    UINTN info_bytes = 0;

    image->device = device;
    status = uefi_call_wrapper(BS->HandleProtocol, 3, device, &simple_fs_guid, (VOID **)&filesystem);
    if (EFI_ERROR(status) || !filesystem)
        goto filesystem_error;
    if (!filesystem->OpenVolume)
        return EFI_UNSUPPORTED;
    status = uefi_call_wrapper(filesystem->OpenVolume, 2, filesystem, &root);
    if (EFI_ERROR(status) || !root) {
        status = EFI_ERROR(status) ? status : EFI_UNSUPPORTED;
        Print(L"repart: EFI filesystem could not be opened (0x%lx).\r\n", status);
        return status;
    }
    image->root = root;
    if (!root->Open)
        return EFI_UNSUPPORTED;
    status = open_file(root, path, &recovery_file);
    if (EFI_ERROR(status)) {
        if (status == EFI_NOT_FOUND)
            Print(L"repart: pinned recovery path is absent on this EFI filesystem.\r\n");
        else
            Print(L"repart: could not open the pinned recovery path (0x%lx).\r\n", status);
        return status;
    }
    if (!recovery_file)
        return EFI_UNSUPPORTED;
    image->file = recovery_file;
    if (!image->file->GetInfo) {
        status = EFI_UNSUPPORTED;
        goto cleanup;
    }
    test_event(L"RepartRecoveryFileFound");

    status = uefi_call_wrapper(image->file->GetInfo, 4, image->file, &GenericFileInfo,
                               &info_bytes, NULL);
    if (status != EFI_BUFFER_TOO_SMALL) {
        if (!EFI_ERROR(status))
            status = EFI_COMPROMISED_DATA;
        Print(L"repart: could not read recovery file metadata (0x%lx).\r\n", status);
        return status;
    }
    status = uefi_call_wrapper(BS->AllocatePool, 3, EfiLoaderData, info_bytes, (VOID **)&info);
    if (EFI_ERROR(status)) {
        Print(L"repart: could not allocate recovery metadata buffer (0x%lx).\r\n", status);
        return status;
    }
    status = uefi_call_wrapper(image->file->GetInfo, 4, image->file, &GenericFileInfo, &info_bytes, info);
    if (EFI_ERROR(status)) {
        Print(L"repart: could not read recovery file metadata (0x%lx).\r\n", status);
        goto cleanup;
    }
    if (info_bytes < sizeof(EFI_FILE_INFO)) {
        status = EFI_COMPROMISED_DATA;
        goto cleanup;
    }
    if (info->Attribute & EFI_FILE_DIRECTORY) {
        status = EFI_UNSUPPORTED;
        goto cleanup;
    }
    if (info->FileSize == 0 || info->FileSize > EFI_IMAGE_LIMIT || info->FileSize > (UINT64)~(UINTN)0) {
        status = EFI_BAD_BUFFER_SIZE;
        goto cleanup;
    }

    image->bytes = (UINTN)info->FileSize;
    status = uefi_call_wrapper(BS->AllocatePool, 3, EfiLoaderData, image->bytes, (VOID **)&image->data);
    if (EFI_ERROR(status)) {
        Print(L"repart: could not allocate recovery image buffer (0x%lx).\r\n", status);
        goto cleanup;
    }
    status = read_exact(image->file, image->data, image->bytes);
    if (EFI_ERROR(status))
        Print(L"repart: could not read recovery image bytes (0x%lx).\r\n", status);

cleanup:
    uefi_call_wrapper(BS->FreePool, 1, info);
    return status;

filesystem_error:
    status = EFI_ERROR(status) ? status : EFI_UNSUPPORTED;
    Print(L"repart: recovery device has no usable EFI filesystem (0x%lx).\r\n", status);
    return status;
}

static EFI_STATUS verify_image_hash(const struct efi_file_image *image, const UINT8 *expected)
{
    UINT8 digest[32];

    sha256_digest(image->data, image->bytes, digest);
    return bytes_equal(digest, expected, sizeof(digest))
        ? EFI_SUCCESS : EFI_SECURITY_VIOLATION;
}

static VOID dispose_image(struct efi_file_image *image)
{
    if (image->file)
        close_file(&image->file);
    if (image->root)
        close_file(&image->root);
    if (image->data)
        uefi_call_wrapper(BS->FreePool, 1, image->data);
    image->file = NULL;
    image->root = NULL;
    image->data = NULL;
    image->bytes = 0;
}

static EFI_STATUS start_verified_image(EFI_HANDLE parent, EFI_HANDLE device)
{
    struct efi_file_image image;
    EFI_HANDLE child = NULL;
    EFI_DEVICE_PATH *device_path = NULL;
    EFI_STATUS status;
    UINT8 expected[32];
    UINTN exit_data_bytes = 0;
    CHAR16 *exit_data = NULL;

    ZeroMem(&image, sizeof(image));
    status = get_expected_hash(expected);
    if (EFI_ERROR(status))
        return status;
    status = read_recovery_file(device, recovery_path, &image);
    if (EFI_ERROR(status))
        goto cleanup;
    status = verify_image_hash(&image, expected);
    if (EFI_ERROR(status)) {
        if (status == EFI_SECURITY_VIOLATION)
            Print(L"repart: recovery image SHA-256 does not match the pinned digest.\r\n");
        else
            Print(L"repart: recovery image SHA-256 verification failed (0x%lx).\r\n", status);
        goto cleanup;
    }
    test_event(L"RepartRecoveryHashVerified");
    Print(L"repart: verified recovery image (%lu bytes)\r\n", (UINT64)image.bytes);
    device_path = FileDevicePath(image.device, (CHAR16 *)recovery_path);
    if (!device_path) {
        status = EFI_OUT_OF_RESOURCES;
        Print(L"repart: could not construct recovery image device path (0x%lx).\r\n", status);
        goto cleanup;
    }
    status = uefi_call_wrapper(BS->LoadImage, 6, FALSE, parent, device_path,
                               image.data, image.bytes, &child);
    if (EFI_ERROR(status)) {
        Print(L"repart: firmware refused the verified recovery PE (LoadImage 0x%lx).\r\n", status);
        goto cleanup;
    }
    status = uefi_call_wrapper(BS->StartImage, 3, child, &exit_data_bytes, &exit_data);
    if (exit_data)
        uefi_call_wrapper(BS->FreePool, 1, exit_data);
    if (EFI_ERROR(status)) {
        Print(L"repart: recovery EFI application returned with status 0x%lx.\r\n", status);
    } else {
        Print(L"repart: recovery EFI application returned to the selector.\r\n");
        status = EFI_ABORTED;
    }

cleanup:
    if (child)
        uefi_call_wrapper(BS->UnloadImage, 1, child);
    if (device_path)
        uefi_call_wrapper(BS->FreePool, 1, device_path);
    dispose_image(&image);
    return status;
}

#if REPART_IMAGE_SOURCE == 0
static EFI_STATUS connect_available_controllers(void)
{
    EFI_HANDLE *handles = NULL;
    UINTN count = 0, i;
    EFI_STATUS status;
    EFI_STATUS last_error = EFI_SUCCESS;

    status = uefi_call_wrapper(BS->LocateHandleBuffer, 5, AllHandles, NULL, NULL, &count, &handles);
    if (EFI_ERROR(status))
        return status;
    for (i = 0; i < count; i++) {
        status = uefi_call_wrapper(BS->ConnectController, 4, handles[i], NULL, NULL, TRUE);
        if (EFI_ERROR(status) && status != EFI_ALREADY_STARTED && status != EFI_NOT_FOUND &&
            status != EFI_UNSUPPORTED && status != EFI_INVALID_PARAMETER)
            last_error = status;
    }
    uefi_call_wrapper(BS->FreePool, 1, handles);
    if (EFI_ERROR(last_error))
        Print(L"repart: some EFI controllers could not be connected (0x%lx); continuing scan.\r\n",
              last_error);
    return EFI_SUCCESS;
}

static EFI_STATUS start_local_recovery(EFI_HANDLE parent)
{
    EFI_HANDLE *devices = NULL;
    UINTN count = 0, i;
    EFI_STATUS locate_status;
    EFI_STATUS last_status = EFI_NOT_FOUND;

    locate_status = connect_available_controllers();
    if (EFI_ERROR(locate_status))
        Print(L"repart: could not enumerate EFI controllers (0x%lx); scanning connected filesystems.\r\n",
              locate_status);
    locate_status = uefi_call_wrapper(BS->LocateHandleBuffer, 5, ByProtocol, &simple_fs_guid,
                                      NULL, &count, &devices);
    if (EFI_ERROR(locate_status)) {
        Print(L"repart: could not enumerate EFI filesystems (0x%lx).\r\n", locate_status);
        return locate_status;
    }
    Print(L"repart: scanning %u connected EFI filesystems for pinned maintenance.\r\n",
          (UINT32)count);
    for (i = 0; i < count; i++) {
        EFI_STATUS status = start_verified_image(parent, devices[i]);

        if (status == EFI_NOT_FOUND || status == EFI_UNSUPPORTED)
            continue;
        if (status == EFI_DEVICE_ERROR || status == EFI_SECURITY_VIOLATION) {
            last_status = status;
            continue;
        }
        if (EFI_ERROR(status) || status == EFI_ABORTED) {
            uefi_call_wrapper(BS->FreePool, 1, devices);
            return status;
        }
    }
    uefi_call_wrapper(BS->FreePool, 1, devices);
    Print(L"repart: no pinned maintenance image succeeded on %u EFI filesystems (0x%lx).\r\n",
          (UINT32)count, last_status);
    return last_status;
}
#endif

#if REPART_IMAGE_SOURCE == 1
static EFI_STATUS start_esp_recovery(EFI_HANDLE parent, EFI_HANDLE device)
{
    return start_verified_image(parent, device);
}
#endif

static EFI_STATUS start_recovery(EFI_HANDLE parent, EFI_HANDLE own_device)
{
#if REPART_IMAGE_SOURCE == 1
    return start_esp_recovery(parent, own_device);
#else
    (void)own_device;
    return start_local_recovery(parent);
#endif
}

static EFI_STATUS read_hold_state(EFI_HANDLE image_handle, struct efi_journal *journal)
{
    ZeroMem(journal, sizeof(*journal));
    return read_selector_state(image_handle, journal);
}

static EFI_STATUS restore_original_boot_order(void)
{
    EFI_STATUS status;
    UINT32 attributes = 0;
    UINT32 bootnext_attributes = 0;
    UINT8 current[256];
    UINT16 current_bootnext = 0;
    UINTN current_size = sizeof(current);
    UINTN bootnext_size = sizeof(current_bootnext);
    UINT16 expected[64];
    struct saved_boot_option saved[EFI_BOOT_OPTION_LIMIT];
    UINTN expected_count = 0;
    UINTN saved_count = 0;
    UINTN original_index = (UINTN)-1;
    UINT16 original_live = 0;
    BOOLEAN original_found = FALSE;
    UINTN i, j;
    static CHAR16 name[] = L"BootOrder";
    static CHAR16 bootnext_name[] = L"BootNext";
    BOOLEAN order_matches = FALSE;
    BOOLEAN bootnext_ready = FALSE;
    BOOLEAN order_changed = FALSE;

    status = parse_saved_boot_options(saved, &saved_count, &original_index);
    if (EFI_ERROR(status))
        return status;
    status = match_live_boot_options(saved, saved_count);
    if (EFI_ERROR(status))
        return status;
    for (i = 0; i < saved_count; i++) {
        UINT16 entry;
        BOOLEAN present = FALSE;

        if (!saved[i].has_digest)
            continue;
        if (saved[i].matches != 1) {
            if (i == original_index) {
                Print(saved[i].matches ?
                      L"repart: original production EFI option is ambiguous; keeping recovery selected.\r\n" :
                      L"repart: original production EFI option is missing; keeping recovery selected.\r\n");
                return saved[i].matches ? EFI_COMPROMISED_DATA : EFI_NOT_FOUND;
            }
            continue;
        }
        entry = saved[i].live_number;
        for (j = 0; j < expected_count; j++)
            if (expected[j] == entry)
                present = TRUE;
        if (!present) {
            if (expected_count >= sizeof(expected) / sizeof(expected[0]))
                return EFI_COMPROMISED_DATA;
            expected[expected_count++] = entry;
        }
        if (i == original_index) {
            original_live = entry;
            original_found = TRUE;
        }
    }
    if (!expected_count || !original_found)
        return EFI_NOT_FOUND;

    status = uefi_call_wrapper(RT->GetVariable, 5, name, &global_variable_guid, &attributes,
                               &current_size, current);
    if (!EFI_ERROR(status) && current_size == expected_count * sizeof(UINT16) &&
        bytes_equal(current, (const UINT8 *)expected, current_size))
        order_matches = TRUE;
    if (status != EFI_SUCCESS && status != EFI_NOT_FOUND && status != EFI_BUFFER_TOO_SMALL)
        return status;
    if (status == EFI_BUFFER_TOO_SMALL)
        return EFI_BAD_BUFFER_SIZE;

    status = uefi_call_wrapper(RT->GetVariable, 5, bootnext_name, &global_variable_guid,
                               &bootnext_attributes, &bootnext_size, &current_bootnext);
    if (status == EFI_NOT_FOUND) {
        bootnext_ready = FALSE;
    } else if (EFI_ERROR(status)) {
        return status;
    } else if (bootnext_size != sizeof(original_live) || current_bootnext != original_live) {
        Print(L"repart: unrelated BootNext is pending; keeping recovery selected.\r\n");
        return EFI_ACCESS_DENIED;
    } else {
        bootnext_ready = TRUE;
    }

    /*
     * Publish BootOrder before BootNext. A failed order write must not leave
     * BootNext armed, or the next reset boots production once and skips the
     * selector that still has to finish the order update.
     */
    if (!order_matches) {
        status = uefi_call_wrapper(RT->SetVariable, 5, name, &global_variable_guid,
                                   EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS |
                                   EFI_VARIABLE_RUNTIME_ACCESS, expected_count * sizeof(UINT16), expected);
        if (EFI_ERROR(status))
            return status;
        order_changed = TRUE;
        current_size = sizeof(current);
        status = uefi_call_wrapper(RT->GetVariable, 5, name, &global_variable_guid, &attributes,
                                   &current_size, current);
        if (EFI_ERROR(status) || current_size != expected_count * sizeof(UINT16) ||
            !bytes_equal(current, (const UINT8 *)expected, current_size))
            return EFI_ERROR(status) ? status : EFI_DEVICE_ERROR;
    }

    if (!bootnext_ready) {
        status = uefi_call_wrapper(RT->SetVariable, 5, bootnext_name, &global_variable_guid,
                                   EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS |
                                   EFI_VARIABLE_RUNTIME_ACCESS, sizeof(original_live), &original_live);
        if (EFI_ERROR(status)) {
            if (order_changed)
                uefi_call_wrapper(RT->SetVariable, 5, bootnext_name, &global_variable_guid, 0, 0, NULL);
            return status;
        }
        bootnext_size = sizeof(current_bootnext);
        status = uefi_call_wrapper(RT->GetVariable, 5, bootnext_name, &global_variable_guid,
                                   &bootnext_attributes, &bootnext_size, &current_bootnext);
        if (EFI_ERROR(status) || bootnext_size != sizeof(original_live) || current_bootnext != original_live) {
            /* BootNext was written; clear it so a later reset cannot one-shot production. */
            uefi_call_wrapper(RT->SetVariable, 5, bootnext_name, &global_variable_guid, 0, 0, NULL);
            return EFI_ERROR(status) ? status : EFI_DEVICE_ERROR;
        }
    }
    Print(L"repart: verified BootNext Boot%04x and EFI LoadOption-bound BootOrder.\r\n", original_live);
    test_event(L"RepartBootOrderRestored");
    return EFI_SUCCESS;
}

static EFI_STATUS restart_with_original_boot_order(void)
{
    EFI_STATUS status = restore_original_boot_order();

    if (EFI_ERROR(status))
        return status;
    if (!RT->ResetSystem)
        return EFI_UNSUPPORTED;

    Print(L"repart: restarting firmware with the original BootOrder.\r\n");
    test_event(L"RepartFirmwareReset");
#ifdef REPART_TEST_RESET_ERROR
    return EFI_DEVICE_ERROR;
#else
    uefi_call_wrapper(RT->ResetSystem, 4, EfiResetCold, EFI_SUCCESS, 0, NULL);
    return EFI_DEVICE_ERROR;
#endif
}

static VOID wait_for_recovery(EFI_HANDLE image_handle, EFI_HANDLE own_device)
{
    EFI_EVENT timer = NULL;
    EFI_STATUS status;

#if REPART_IMAGE_SOURCE == 0
    (void)own_device;
#endif
    Print(L"repart: recovery hold. Check the selected image source and press a key to retry.\r\n");
    test_event(L"RepartRecoveryHold");
#ifdef REPART_TEST_NO_TIMER
    status = EFI_DEVICE_ERROR;
#else
    status = uefi_call_wrapper(BS->CreateEvent, 5, EVT_TIMER, TPL_CALLBACK, NULL, NULL, &timer);
#endif
    if (!EFI_ERROR(status) && timer) {
        status = uefi_call_wrapper(BS->SetTimer, 3, timer, TimerPeriodic, HOLD_INTERVAL_100NS);
        if (EFI_ERROR(status)) {
            uefi_call_wrapper(BS->CloseEvent, 1, timer);
            timer = NULL;
        }
    } else {
        timer = NULL;
    }
    if (!timer) {
        Print(L"repart: timed event unavailable (0x%lx); recovery will retry with firmware stalls.\r\n",
              status);
        test_event(L"RepartTimerUnavailable");
    }

    for (;;) {
        EFI_EVENT events[2];
        UINTN event_count = 0;
        UINTN key_event = (UINTN)-1;
        UINTN selected;
        EFI_INPUT_KEY key;
        struct efi_journal journal;

        if (timer) {
            if (ST->ConIn && ST->ConIn->WaitForKey) {
                key_event = event_count;
                events[event_count++] = ST->ConIn->WaitForKey;
            }
            events[event_count++] = timer;
#ifdef REPART_TEST_WAIT_ERROR
            (void)events;
            selected = 0;
            status = EFI_DEVICE_ERROR;
#else
            status = uefi_call_wrapper(BS->WaitForEvent, 3, event_count, events, &selected);
#endif
            if (EFI_ERROR(status)) {
                Print(L"repart: event wait failed (0x%lx); switching to timed firmware stalls.\r\n",
                      status);
                test_event(L"RepartWaitError");
                uefi_call_wrapper(BS->CloseEvent, 1, timer);
                timer = NULL;
                continue;
            }
            if (selected == key_event) {
                status = uefi_call_wrapper(ST->ConIn->ReadKeyStroke, 2, ST->ConIn, &key);
                if (EFI_ERROR(status))
                    Print(L"repart: console key read failed (0x%lx); timed recovery retry continues.\r\n",
                          status);
            }
        } else {
            uefi_call_wrapper(BS->Stall, 1, 5000000);
        }

        status = read_hold_state(image_handle, &journal);
        if (EFI_ERROR(status)) {
            Print(L"repart: selector records remain unreadable or disagree.\r\n");
            status = start_recovery(image_handle, own_device);
            if (!EFI_ERROR(status))
                status = EFI_ABORTED;
            continue;
        }
        if (journal.state == BOOT_STATE_PRODUCTION) {
            status = restart_with_original_boot_order();
            if (EFI_ERROR(status)) {
                Print(L"repart: could not restart after production commit (0x%lx); retaining recovery hold.\r\n",
                      status);
                continue;
            }
            continue;
        }
        status = start_recovery(image_handle, own_device);
        if (EFI_ERROR(status) && journal.state == BOOT_STATE_SAFE) {
            status = restart_with_original_boot_order();
            Print(L"repart: safe fallback reset failed (0x%lx); retaining recovery hold.\r\n", status);
            continue;
        }
        if (!EFI_ERROR(status))
            status = EFI_ABORTED;
        Print(L"repart: recovery start failed with status 0x%lx.\r\n", status);
    }

}

/* GNU-EFI's crt0 calls efi_main with the SysV ABI; firmware callbacks use EFIAPI. */
EFI_STATUS efi_main(EFI_HANDLE image_handle, EFI_SYSTEM_TABLE *system_table)
{
    EFI_STATUS status;
    EFI_LOADED_IMAGE *loaded = NULL;
    struct efi_journal journal;
    UINTN attempt;

    InitializeLib(image_handle, system_table);
    test_event(L"RepartSelectorStarted");
#ifdef REPART_TEST_EVENTS
    if (!sha256_known_answers()) {
        Print(L"repart: SHA-256 known-answer test failed.\r\n");
        test_event(L"RepartSha256TestFailed");
        wait_for_recovery(image_handle, NULL);
        return EFI_SUCCESS;
    }
    test_event(L"RepartSha256TestPassed");
#endif
    Print(L"repart: protected UEFI recovery selector started\r\n");
    status = uefi_call_wrapper(BS->HandleProtocol, 3, image_handle, &loaded_image_guid, (VOID **)&loaded);
    if (EFI_ERROR(status) || !loaded) {
        Print(L"repart: loaded-image information is unavailable (0x%lx); entering recovery hold.\r\n",
              status);
        wait_for_recovery(image_handle, NULL);
        return EFI_SUCCESS;
    }

    for (attempt = 0; attempt < 8; attempt++) {
        status = read_hold_state(image_handle, &journal);
        if (!EFI_ERROR(status))
            break;
        Print(L"repart: protected journal read failed (attempt %u): 0x%lx\r\n",
              (UINT32)(attempt + 1), status);
        uefi_call_wrapper(BS->Stall, 1, 250000);
    }
    if (EFI_ERROR(status)) {
        test_event(L"RepartJournalInvalid");
        Print(L"repart: journal state is unavailable; trying the pinned recovery image.\r\n");
        status = start_recovery(image_handle, loaded->DeviceHandle);
        if (!EFI_ERROR(status))
            status = EFI_ABORTED;
        wait_for_recovery(image_handle, loaded->DeviceHandle);
        return EFI_SUCCESS;
    }

    if (journal.state == BOOT_STATE_SAFE)
        test_event(L"RepartStateSafe");
    else if (journal.state == BOOT_STATE_RECOVERY)
        test_event(L"RepartStateRecovery");
    else if (journal.state == BOOT_STATE_CANDIDATE)
        test_event(L"RepartStateCandidate");
    else if (journal.state == BOOT_STATE_PRODUCTION)
        test_event(L"RepartStateProduction");

    if (journal.state == BOOT_STATE_PRODUCTION) {
        status = restart_with_original_boot_order();
        if (EFI_ERROR(status)) {
            Print(L"repart: could not restart after production commit (0x%lx); retaining recovery hold.\r\n",
                  status);
            wait_for_recovery(image_handle, loaded->DeviceHandle);
            return EFI_SUCCESS;
        }
        return EFI_SUCCESS;
    }

    for (;;) {
        status = start_recovery(image_handle, loaded->DeviceHandle);
        test_event(L"RepartRecoveryReturned");
        if (EFI_ERROR(status) && journal.state == BOOT_STATE_SAFE) {
            status = restart_with_original_boot_order();
            Print(L"repart: safe fallback reset failed (0x%lx); retaining recovery hold.\r\n", status);
            wait_for_recovery(image_handle, loaded->DeviceHandle);
            return EFI_SUCCESS;
        }
        if (!EFI_ERROR(status))
            status = EFI_ABORTED;
        Print(L"repart: recovery start failed with status 0x%lx.\r\n", status);
        wait_for_recovery(image_handle, loaded->DeviceHandle);
        return EFI_SUCCESS;
    }
}
