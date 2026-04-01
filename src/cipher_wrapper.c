#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "cipher_wrapper.h"
#include "tuya_cloud_types.h"
#include "log.h"

#include "psa/crypto.h"
#include "mbedtls/platform.h"
#include "mbedtls/md.h"


int mbedtls_cipher_auth_encrypt_wrapper(const cipher_params_t* input,
                                        unsigned char *output, size_t *olen,
                                        unsigned char *tag, size_t tag_len)
{
    if (input == NULL || output == NULL || olen == NULL) {
        return OPRT_INVALID_PARM;
    }

    psa_status_t status;
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key_id = 0;
    size_t out_len = 0;

    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attributes, input->cipher_type);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attributes, input->key_len * 8);

    status = psa_import_key(&attributes, input->key, input->key_len, &key_id);
    if (status != PSA_SUCCESS) {
        log_error("psa_import_key failed: %d", status);
        return OPRT_COM_ERROR;
    }

    /* PSA appends the tag to the output buffer, so we need room for
     * ciphertext + tag. We then split them to match the old interface. */
    status = psa_aead_encrypt(key_id, input->cipher_type,
                              input->nonce, input->nonce_len,
                              input->ad, input->ad_len,
                              input->data, input->data_len,
                              output, input->data_len + tag_len, &out_len);

    psa_destroy_key(key_id);

    if (status != PSA_SUCCESS) {
        log_error("psa_aead_encrypt failed: %d", status);
        return OPRT_COM_ERROR;
    }

    *olen = out_len - tag_len;
    memcpy(tag, output + *olen, tag_len);
    return OPRT_OK;
}

int mbedtls_cipher_auth_decrypt_wrapper(const cipher_params_t* input,
                                        unsigned char *output, size_t *olen,
                                        unsigned char *tag, size_t tag_len)
{
    if (input == NULL || output == NULL || olen == NULL) {
        return OPRT_INVALID_PARM;
    }

    psa_status_t status;
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key_id = 0;

    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attributes, input->cipher_type);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attributes, input->key_len * 8);

    status = psa_import_key(&attributes, input->key, input->key_len, &key_id);
    if (status != PSA_SUCCESS) {
        log_error("psa_import_key failed: %d", status);
        return OPRT_COM_ERROR;
    }

    /* PSA expects ciphertext + tag concatenated in a single input buffer. */
    size_t ciphertext_with_tag_len = input->data_len + tag_len;
    unsigned char *ciphertext_with_tag = mbedtls_calloc(1, ciphertext_with_tag_len);
    if (ciphertext_with_tag == NULL) {
        psa_destroy_key(key_id);
        return OPRT_MALLOC_FAILED;
    }
    memcpy(ciphertext_with_tag, input->data, input->data_len);
    memcpy(ciphertext_with_tag + input->data_len, tag, tag_len);

    status = psa_aead_decrypt(key_id, input->cipher_type,
                              input->nonce, input->nonce_len,
                              input->ad, input->ad_len,
                              ciphertext_with_tag, ciphertext_with_tag_len,
                              output, input->data_len, olen);

    mbedtls_free(ciphertext_with_tag);
    psa_destroy_key(key_id);

    if (status != PSA_SUCCESS) {
        log_error("psa_aead_decrypt failed: %d", status);
        return OPRT_COM_ERROR;
    }

    return OPRT_OK;
}

int mbedtls_message_digest(mbedtls_md_type_t md_type,
                           const uint8_t* input, size_t ilen,
                           uint8_t* digest)
{
    if (input == NULL || ilen == 0 || digest == NULL)
        return -1;

    mbedtls_md_context_t md_ctx;
    mbedtls_md_init(&md_ctx);
    int ret = mbedtls_md_setup(&md_ctx, mbedtls_md_info_from_type(md_type), 0);
    if (ret != 0) {
        log_error("mbedtls_md_setup() returned -0x%04x\n", -ret);
        goto exit;
    }

    mbedtls_md_starts(&md_ctx);
    mbedtls_md_update(&md_ctx, input, ilen);
    mbedtls_md_finish(&md_ctx, digest);

exit:
    mbedtls_md_free(&md_ctx);
    return ret;
}

int mbedtls_message_digest_hmac(mbedtls_md_type_t md_type,
                                const uint8_t* key, size_t keylen,
                                const uint8_t* input, size_t ilen,
                                uint8_t* digest)
{
    if (key == NULL || keylen == 0 || input == NULL || ilen == 0 || digest == NULL)
        return -1;

    psa_algorithm_t alg;
    switch (md_type) {
        case MBEDTLS_MD_SHA256: alg = PSA_ALG_HMAC(PSA_ALG_SHA_256); break;
        case MBEDTLS_MD_SHA1:   alg = PSA_ALG_HMAC(PSA_ALG_SHA_1);   break;
        case MBEDTLS_MD_SHA512: alg = PSA_ALG_HMAC(PSA_ALG_SHA_512); break;
        case MBEDTLS_MD_MD5:    alg = PSA_ALG_HMAC(PSA_ALG_MD5);     break;
        default:
            log_error("unsupported md_type: %d", md_type);
            return -1;
    }

    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attributes, alg);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_HMAC);
    psa_set_key_bits(&attributes, keylen * 8);

    psa_key_id_t key_id = 0;
    psa_status_t status = psa_import_key(&attributes, key, keylen, &key_id);
    if (status != PSA_SUCCESS) {
        log_error("psa_import_key failed: %d", status);
        return -1;
    }

    size_t digest_len = 0;
    status = psa_mac_compute(key_id, alg, input, ilen,
                             digest, PSA_MAC_MAX_SIZE, &digest_len);
    psa_destroy_key(key_id);

    if (status != PSA_SUCCESS) {
        log_error("psa_mac_compute failed: %d", status);
        return -1;
    }

    return 0;
}