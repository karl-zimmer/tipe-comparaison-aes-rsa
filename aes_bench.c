#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <time.h>

#define BLOCK_SIZE 16
#define KEY_SIZE 16
#define DEFAULT_SIZE 50000      // même valeur dans rsa_bench.c, pour comparer à taille égale
#define MAX_SIZE 100000000

void handle_error(const char *msg) {
    fprintf(stderr, "Erreur : %s\n", msg);
    exit(EXIT_FAILURE);
}

void generate_random_string(char *str, int n) {
    const char charset[] = "abcdefghijklmnopqrstuvwxyz"
                           "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                           "0123456789"
                           "!@#$%^&*()-_=+[]{};:,.<>?/";
    int charset_size = sizeof(charset) - 1;

    unsigned char *random_bytes = malloc(n);
    if (!random_bytes) handle_error("allocation mémoire");
    if (RAND_bytes(random_bytes, n) != 1)
        handle_error("génération du message aléatoire");

    for (int i = 0; i < n; ++i) {
        str[i] = charset[random_bytes[i] % charset_size];
    }
    str[n] = '\0';
    free(random_bytes);
}

int aes_encrypt(const unsigned char *plaintext, int plaintext_len,
                const unsigned char *key, const unsigned char *iv,
                unsigned char *ciphertext) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len, ciphertext_len;

    if (!ctx) handle_error("échec de EVP_CIPHER_CTX_new");
    if (!EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv))
        handle_error("échec de EncryptInit");
    if (!EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len))
        handle_error("échec de EncryptUpdate");
    ciphertext_len = len;
    if (!EVP_EncryptFinal_ex(ctx, ciphertext + len, &len))
        handle_error("échec de EncryptFinal");
    ciphertext_len += len;
    EVP_CIPHER_CTX_free(ctx);

    return ciphertext_len;
}

int aes_decrypt(const unsigned char *ciphertext, int ciphertext_len,
                const unsigned char *key, const unsigned char *iv,
                unsigned char *plaintext) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len, plaintext_len;

    if (!ctx) handle_error("échec de EVP_CIPHER_CTX_new");
    if (!EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv))
        handle_error("échec de DecryptInit");
    if (!EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len))
        handle_error("échec de DecryptUpdate");
    plaintext_len = len;
    if (!EVP_DecryptFinal_ex(ctx, plaintext + len, &len))
        handle_error("échec de DecryptFinal");
    plaintext_len += len;
    EVP_CIPHER_CTX_free(ctx);

    return plaintext_len;
}

double get_elapsed_ms(struct timespec start, struct timespec end) {
    return (end.tv_sec - start.tv_sec) * 1000.0 +
           (end.tv_nsec - start.tv_nsec) / 1000000.0;
}

// Taille du message : premier argument du programme, 50 000 caractères par défaut
int read_size(int argc, char **argv) {
    if (argc < 2) return DEFAULT_SIZE;
    char *end;
    long n = strtol(argv[1], &end, 10);
    if (*argv[1] == '\0' || *end != '\0' || n < 1 || n > MAX_SIZE) {
        fprintf(stderr, "Usage : %s [taille du message, de 1 à %d]\n", argv[0], MAX_SIZE);
        exit(EXIT_FAILURE);
    }
    return (int)n;
}

int main(int argc, char **argv) {
    const int PLAINTEXT_LEN = read_size(argc, argv);

    unsigned char key[KEY_SIZE];
    unsigned char iv[BLOCK_SIZE];

    char *plaintext = malloc(PLAINTEXT_LEN + 1);
    unsigned char *ciphertext = malloc(PLAINTEXT_LEN + BLOCK_SIZE);
    unsigned char *decryptedtext = malloc(PLAINTEXT_LEN + BLOCK_SIZE + 1);

    if (!plaintext || !ciphertext || !decryptedtext) {
        fprintf(stderr, "Erreur : allocation mémoire\n");
        return EXIT_FAILURE;
    }

    if (RAND_bytes(key, KEY_SIZE) != 1 || RAND_bytes(iv, BLOCK_SIZE) != 1)
        handle_error("génération de la clé et de l'IV");

    generate_random_string(plaintext, PLAINTEXT_LEN);

    struct timespec start_total, end_total;
    struct timespec start_enc, end_enc;
    struct timespec start_dec, end_dec;

    clock_gettime(CLOCK_MONOTONIC, &start_total);

    clock_gettime(CLOCK_MONOTONIC, &start_enc);
    int ciphertext_len = aes_encrypt((unsigned char *)plaintext, PLAINTEXT_LEN, key, iv, ciphertext);
    clock_gettime(CLOCK_MONOTONIC, &end_enc);

    clock_gettime(CLOCK_MONOTONIC, &start_dec);
    int decrypted_len = aes_decrypt(ciphertext, ciphertext_len, key, iv, decryptedtext);
    clock_gettime(CLOCK_MONOTONIC, &end_dec);

    clock_gettime(CLOCK_MONOTONIC, &end_total);

    decryptedtext[decrypted_len] = '\0';

    double time_enc_ms = get_elapsed_ms(start_enc, end_enc);
    double time_dec_ms = get_elapsed_ms(start_dec, end_dec);
    double time_total_ms = get_elapsed_ms(start_total, end_total);

    printf("AES-128-CBC, message de %d caractères\n", PLAINTEXT_LEN);
    printf("Temps chiffrement    : %.6f ms\n", time_enc_ms);
    printf("Temps déchiffrement  : %.6f ms\n", time_dec_ms);
    printf("Temps total          : %.6f ms\n", time_total_ms);

    int correct = decrypted_len == PLAINTEXT_LEN && memcmp(plaintext, decryptedtext, PLAINTEXT_LEN) == 0;
    if (correct) {
        printf("Déchiffrement correct\n");
    } else {
        printf("Déchiffrement incorrect\n");
    }

    free(plaintext);
    free(ciphertext);
    free(decryptedtext);

    return correct ? EXIT_SUCCESS : EXIT_FAILURE;
}
