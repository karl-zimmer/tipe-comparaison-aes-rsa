CC = gcc
CFLAGS = -O2 -Wall -Wextra
LDLIBS = -lcrypto

# Tailles autour des limites de bloc : 16 octets pour AES, 214 pour RSA-OAEP
TAILLES = 1 15 16 17 213 214 215 50000

all: aes_bench rsa_bench

%: %.c
	$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)

test: all
	@for n in $(TAILLES); do \
		./aes_bench $$n > /dev/null && ./rsa_bench $$n > /dev/null \
		&& echo "taille $$n : OK" || { echo "taille $$n : ECHEC"; exit 1; }; \
	done

clean:
	rm -f aes_bench rsa_bench

.PHONY: all test clean
