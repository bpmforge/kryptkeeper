set -e
apt-get update -qq && apt-get install -y -qq cryptsetup-bin >/dev/null 2>&1
cd /w
rm -f *.img
P=kk-test-throwaway-passphrase
for n in luks1 luks2-pbkdf2 luks2-argon2id; do truncate -s 32M $n.img; done
echo -n $P | cryptsetup luksFormat --batch-mode --type luks1 --pbkdf-force-iterations 1000 luks1.img -
printf '%s\n%s' $P second-throwaway | cryptsetup luksAddKey --batch-mode --pbkdf-force-iterations 2000 luks1.img -
echo -n $P | cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 luks2-pbkdf2.img -
echo -n $P | cryptsetup luksFormat --batch-mode --type luks2 --pbkdf argon2id --pbkdf-memory 65536 --pbkdf-parallel 1 --pbkdf-force-iterations 4 --sector-size 4096 luks2-argon2id.img -
printf '%s\n%s' $P second-throwaway | cryptsetup luksAddKey --batch-mode --pbkdf pbkdf2 --pbkdf-force-iterations 3000 luks2-argon2id.img -
cat > tpm2.json <<'J'
{"type":"systemd-tpm2","keyslots":["1"],"tpm2-blob":"RkFLRS1UUE0yLUJMT0I=","tpm2-pcrs":[7,11],"tpm2-pcr-bank":"sha256","tpm2-primary-alg":"ecc","tpm2-policy-hash":"RkFLRS1QT0xJQ1k=","tpm2-pin":true}
J
cat > clevis.json <<'J'
{"type":"clevis","keyslots":["1"],"jwe":{"protected":"RkFLRS1KV0U","encrypted_key":"RkFLRS1LRVk"}}
J
cryptsetup token import --token-id 0 --json-file tpm2.json luks2-argon2id.img
cryptsetup token import --token-id 1 --json-file clevis.json luks2-argon2id.img
for n in luks1 luks2-pbkdf2 luks2-argon2id; do cryptsetup luksDump $n.img > $n.dump; done
