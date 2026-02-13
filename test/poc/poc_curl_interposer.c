/*
 * PoC interposer for libcurl calls used by the KMC crypto service interface.
 *
 * This is intentionally minimal: it stubs cURL network I/O and injects a
 * deterministic JSON response into the memory_write buffer used by
 * cryptography_interface_kmc_crypto_service.template.c.
 *
 * Usage (Linux):
 *   gcc -shared -fPIC -O2 test/poc/poc_curl_interposer.c -o poc_curl_interposer.so
 *   LD_PRELOAD=./poc_curl_interposer.so POC_CURL_RESPONSE='{"metadata":"keyRef:abc,"}' ./bin/ut_...
 */

#include <curl/curl.h>

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

/* libcurl may define type-checking macros for these names; undef so we can
 * provide interposed symbols with the real function names. */
#ifdef curl_easy_setopt
#undef curl_easy_setopt
#endif
#ifdef curl_easy_getinfo
#undef curl_easy_getinfo
#endif

/* Mirror the struct layout used in src/crypto/kmc/... */
typedef struct
{
    char  *response;
    size_t size;
    size_t max_size;
} memory_write;

static void *g_write_data = NULL;

CURLcode curl_easy_setopt(CURL *handle, CURLoption option, ...)
{
    (void)handle;
    va_list ap;
    va_start(ap, option);
    if (option == CURLOPT_WRITEDATA)
    {
        g_write_data = va_arg(ap, void *);
    }
    va_end(ap);
    return CURLE_OK;
}

CURLcode curl_easy_getinfo(CURL *handle, CURLINFO info, ...)
{
    (void)handle;
    va_list ap;
    va_start(ap, info);
    if (info == CURLINFO_RESPONSE_CODE)
    {
        long *response_code = va_arg(ap, long *);
        if (response_code != NULL)
        {
            *response_code = 200;
        }
    }
    va_end(ap);
    return CURLE_OK;
}

CURLcode curl_easy_perform(CURL *handle)
{
    (void)handle;
    const char *resp = getenv("POC_CURL_RESPONSE");
    if (resp == NULL)
    {
        resp = "{\"metadata\":\"keyRef:abc,\"}";
    }

    if (g_write_data != NULL)
    {
        memory_write *chunk_write = (memory_write *)g_write_data;
        size_t        len         = strlen(resp);
        char         *buf         = (char *)malloc(len + 1);
        if (buf != NULL)
        {
            memcpy(buf, resp, len + 1);
            chunk_write->response  = buf;
            chunk_write->size      = len;
            chunk_write->max_size  = len + 1;
        }
    }
    return CURLE_OK;
}
