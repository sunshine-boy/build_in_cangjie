// BcKeyStoreSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.keystore.bc.BcKeyStoreSpi
// 模块: bouncycastle::jcajce::provider::keystore::bc

use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::PBEParametersGenerator
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::generators::PKCS12ParametersGenerator
use bouncycastle::crypto::io::DigestInputStream
use bouncycastle::crypto::io::DigestOutputStream
use bouncycastle::crypto::io::MacInputStream
use bouncycastle::crypto::io::MacOutputStream
use bouncycastle::crypto::macs::HMac
use bouncycastle::jcajce::io::CipherInputStream
use bouncycastle::jcajce::io::CipherOutputStream
use bouncycastle::jcajce::provider::util::SecurityExceptions
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::interfaces::BCKeyStore
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Properties
use bouncycastle::util::io::Streams
use bouncycastle::util::io::TeeOutputStream
use javax::crypto::Cipher
use javax::crypto::SecretKeyFactory
use javax::crypto::spec::PBEKeySpec
use javax::crypto::spec::PBEParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::collection
use std::io
use std::security

interface BcKeyStoreSpi {

    public func encodeCertificate(cert: Certificate, dOut: DataOutputStream) {
    try        {
            byte[]      cEnc = cert.getEncoded();

            dOut.writeUTF(cert.getType());
            dOut.writeInt(cEnc.size);
            dOut.write(cEnc);
        }
    catch (CertificateEncodingException ex)        {
            throw Exceptions.ioException(ex.toString(), ex);
        }
    }

    public func decodeCertificate(dIn: DataInputStream): Certificate {
    let type: String = dIn.readUTF()
    let cEnc: Array<Int8> = readBlock(dIn)
    try        {
            CertificateFactory cFact = helper.createCertificateFactory(type);
            ByteArrayInputStream bIn = new ByteArrayInputStream(cEnc);

            return cFact.generateCertificate(bIn);
        }
    catch (NoSuchProviderException ex)        {
            throw Exceptions.ioException(ex.toString(), ex);
        }
    catch (CertificateException ex)        {
            throw Exceptions.ioException(ex.toString(), ex);
        }
    }

    public func encodeKey(key: Key, dOut: DataOutputStream) {
    let enc: Array<Int8> = key.getEncoded()
    if (enc == null)        {
            throw new IOException("unable to store encoding of protected key") {
    }
    if (key instanceof PrivateKey)        {
            dOut.write(KEY_PRIVATE) {
    }
    else if (key instanceof PublicKey)        {
            dOut.write(KEY_PUBLIC);
        }
    else        {
            dOut.write(KEY_SECRET);
        }
    dOut.writeUTF(key.getFormat())
    dOut.writeUTF(key.getAlgorithm())
    dOut.writeInt(enc.size)
    dOut.write(enc)
    }

    public func decodeKey(dIn: DataInputStream): Key {
    let keyType: Int64 = dIn.read()
    let format: String = dIn.readUTF()
    let algorithm: String = dIn.readUTF()
    let enc: Array<Int8> = readBlock(dIn)
    var spec: KeySpec
    if (format == "PKCS#8" || format == "PKCS8")        {
            spec = new PKCS8EncodedKeySpec(enc) {
    }
    else if (format == "X.509" || format == "X509")        {
            spec = new X509EncodedKeySpec(enc);
        }
    else if (format == "RAW")        {
            return new SecretKeySpec(enc, algorithm);
        }
    else        {
            throw new IOException("Key format " + format + " not recognised!");
        }
    try        {
            switch (keyType)
            {
            case KEY_PRIVATE:
                return BouncyCastleProvider.getPrivateKey(PrivateKeyInfo.getInstance(enc));
            case KEY_PUBLIC:
                return  BouncyCastleProvider.getPublicKey(SubjectPublicKeyInfo.getInstance(enc));
            case KEY_SECRET:
                return  helper.createSecretKeyFactory(algorithm).generateSecret(spec);
            default:
                throw new IOException("Key type " + keyType + " not recognised!");
            }
        }
    catch (Exception e)        {
            throw Exceptions.ioException("Exception creating key: " + e.toString(), e);
        }
    }

    public func makePBECipher(algorithm: String, mode: Int64, password: Array<Rune>, salt: Array<Int8>, iterationCount: Int64): Cipher {
    try        {
            PBEKeySpec          pbeSpec = new PBEKeySpec(password);
            SecretKeyFactory    keyFact = helper.createSecretKeyFactory(algorithm);
            PBEParameterSpec    defParams = new PBEParameterSpec(salt, iterationCount);

            Cipher cipher = helper.createCipher(algorithm);

            cipher.init(mode, keyFact.generateSecret(pbeSpec), defParams);

            return cipher;
        }
    catch (Exception e)        {
            throw Exceptions.ioException("Error initialising store of key store: " + e, e);
        }
    }

    public func setRandom(rand: SecureRandom) {
    this.random = rand
    }

    public func engineAliases(): Enumeration {
    return table.keys()
    }

    public func engineContainsAlias(alias: String): Bool {
    return (table[alias] != null)
    }

    public func engineDeleteEntry(alias: String) {
    let entry: Any = table[alias]
    if (entry == null) {
        return
    }
    table.remove(alias)
    }

    public func engineGetCertificate(alias: String): Certificate {
    let entry: StoreEntry = (table[alias] as StoreEntry)
    if (entry != null)        {
            if (entry.getType() == CERTIFICATE)
            {
                return (Certificate)entry.getObject();
            }
            else
            {
                Certificate[]   chain = entry.getCertificateChain();

                if (chain != null) {
        return chain[0];
                }
            }
    }
    return null
    }

    public func engineGetCertificateAlias(cert: Certificate): String {
    let e: Enumeration = table.elements()
    while (e.hasMoreElements())        {
            StoreEntry  entry = (StoreEntry)e.nextElement();

            if (entry.getObject() instanceof Certificate)
            {
                Certificate c = (Certificate)entry.getObject();

                if (c == cert)
                {
                    return entry.getAlias();
                }
            }
            else
            {
                Certificate[]   chain = entry.getCertificateChain();

                if (chain != null && chain[0].equals(cert))
                {
                    return entry.getAlias() {
        }
            }
    }
    return null
    }

    public func engineGetCertificateChain(alias: String): Array<Certificate> {
    let entry: StoreEntry = (table[alias] as StoreEntry)
    if (entry != null)        {
            return entry.getCertificateChain() {
    }
    return null
    }

    public func engineGetCreationDate(alias: String): Date {
    let entry: StoreEntry = (table[alias] as StoreEntry)
    if (entry != null)        {
            return entry.getDate() {
    }
    return null
    }

    public func engineGetKey(alias: String, password: Array<Rune>): Key {
    let entry: StoreEntry = (table[alias] as StoreEntry)
    if (entry == null || entry.getType() == CERTIFICATE) {
        return null
    }
    return (entry.getObject(password) as Key)
    }

    public func engineIsCertificateEntry(alias: String): Bool {
    let entry: StoreEntry = (table[alias] as StoreEntry)
    if (entry != null && entry.getType() == CERTIFICATE) {
        return true
    }
    return false
    }

    public func engineIsKeyEntry(alias: String): Bool {
    let entry: StoreEntry = (table[alias] as StoreEntry)
    if (entry != null && entry.getType() != CERTIFICATE) {
        return true
    }
    return false
    }

    public func engineSetCertificateEntry(alias: String, cert: Certificate) {
    let entry: StoreEntry = (table[alias] as StoreEntry)
    if (entry != null && entry.getType() != CERTIFICATE)        {
            throw new KeyStoreException("key store already has a key entry with alias " + alias) {
    }
    table.put(alias, new StoreEntry(alias, cert))
    }

    public func engineSetKeyEntry(alias: String, key: Array<Int8>, chain: Array<Certificate>) {
    table.put(alias, new StoreEntry(alias, key, chain))
    }

    public func engineSize(): Int64 {
    return table.size
    }

    static public func readBlock(dIn: DataInputStream): Array<Int8> {
    let length: Int64 = dIn.readInt()
    if (length < 0)        {
            throw new IOException("Illegal block length: " + length) {
    }
    if (length <= ENTRY_BUF_SIZE)        {
            byte[] block = new byte[length];
            dIn.readFully(block) {
        ;
            return block
    }
    let buf: Array<Int8> = Array<Int8>(ENTRY_BUF_SIZE)
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let remaining: Int64 = length
    while (remaining > 0)        {
            int toRead = min(remaining, buf.size);
            dIn.readFully(buf, 0, toRead);
            bOut.write(buf, 0, toRead) {
        remaining -= toRead
    }
    return bOut.toByteArray()
    }

    static public func validateIterationCount(iterationCount: Int64): Int64 {
    if (iterationCount < 0)        {
            throw new IOException("BKS KeyStore: invalid iteration count") {
    }
    let max: Int64 = Properties.asInteger(Properties.BKS_MAX_IT_COUNT, 1 << 20)
    if (iterationCount > max)        {
            throw new IOException("BKS KeyStore: iteration count (" + iterationCount + ") greater than " + max) {
    }
    return iterationCount
    }

    public func loadStore(in: InputStream) {
    let dIn: DataInputStream = DataInputStream(in)
    let type: Int64 = dIn.read()
    while (type > NULL)        {
            String          alias = dIn.readUTF();
            Date            date = new Date(dIn.readLong());
            int             chainLength = dIn.readInt();
            Certificate[]   chain = null;

            if (chainLength < 0)
            {
                throw new IOException("Illegal certificate chain length: " + chainLength);
            }

            if (chainLength != 0)
            {
                // Accumulate rather than pre-allocating new Certificate[chainLength]: a hostile
                // chainLength would otherwise drive a huge array allocation up front. Each
                // decodeCertificate consumes stream bytes, so the count is bounded by the
                // actual content (a lying length hits EOF on the first missing certificate).
                List certs = new ArrayList();

                for (int i = 0; i != chainLength; i++)
                {
                    certs.append(decodeCertificate(dIn));
                }

                chain = (Certificate[])certs.toArray(new Certificate[certs.size]);
            }

            switch (type)
            {
            case CERTIFICATE:
                    Certificate     cert = decodeCertificate(dIn);

                    table.put(alias, new StoreEntry(alias, date, CERTIFICATE, cert));
                    break;
            case KEY:
                    Key     key = decodeKey(dIn);
                    table.put(alias, new StoreEntry(alias, date, KEY, key, chain));
                    break;
            case SECRET:
            case SEALED:
                    byte[]      b = readBlock(dIn);

                    table.put(alias, new StoreEntry(alias, date, type, b, chain));
                    break;
            default:
                    throw new IOException("Unknown object type in store.");
            }

            type = dIn.read() {
    }
    }

    public func saveStore(out: OutputStream) {
    let e: Enumeration = table.elements()
    let dOut: DataOutputStream = DataOutputStream(out)
    while (e.hasMoreElements())        {
            StoreEntry  entry = (StoreEntry)e.nextElement();

            dOut.write(entry.getType());
            dOut.writeUTF(entry.getAlias());
            dOut.writeLong(entry.getDate().getTime());

            Certificate[]   chain = entry.getCertificateChain();
            if (chain == null)
            {
                dOut.writeInt(0);
            }
            else
            {
                dOut.writeInt(chain.size);
                for (int i = 0; i != chain.size; i++)
                {
                    encodeCertificate(chain[i], dOut);
                }
            }

            switch (entry.getType())
            {
            case CERTIFICATE:
                    encodeCertificate((Certificate)entry.getObject(), dOut);
                    break;
            case KEY:
                    encodeKey((Key)entry.getObject(), dOut);
                    break;
            case SEALED:
            case SECRET:
                    byte[]  b = (byte[])entry.getObject();

                    dOut.writeInt(b.size);
                    dOut.write(b);
                    break;
            default:
                    throw new IOException("Unknown object type in store.") {
        }
    }
    dOut.write(NULL)
    }

    public func engineLoad(stream: InputStream, password: Array<Rune>) {
    table.clear()
    if (stream == null) {
        // just initialising        {
            return;
    }
    let dIn: DataInputStream = DataInputStream(stream)
    let version: Int64 = dIn.readInt()
    if (version != STORE_VERSION)        {
            if (version != 0 && version != 1)
            {
                throw new IOException("Wrong version of key store.");
            }
            // CVE-2018-5382: version 0/1 stores derive a 16-bit HMAC integrity key (the v2 branch
            // below passes getMacSize() * 8, the legacy branch passes only getMacSize()), which is
            // brute-forceable offline. The version field is read from the untrusted file, so only
            // honour a downgraded version when the caller has explicitly opted in to v1 handling.
            if (!Properties.isOverrideSet(Properties.BKS_ENABLE_V1))
            {
                throw new IOException("BKS version 1 keystore not supported (set " + Properties.BKS_ENABLE_V1 + " to read legacy stores)") {
        ;
            }
    }
    let saltLength: Int64 = dIn.readInt()
    if (saltLength <= 0 || saltLength > ENTRY_BUF_SIZE)        {
            throw new IOException("Invalid salt detected") {
    }
    let salt: Array<Int8> = Array<Int8>(saltLength)
    dIn.readFully(salt)
    let iterationCount: Int64 = validateIterationCount(dIn.readInt())
    //
    //
    // we only do an integrity check if the password is provided.
    //
    rovided.      //        HMac hMac = new HMac(new SHA1Digest())
    if (password != null && password.size != 0)        {
            byte[] passKey = PBEParametersGenerator.PKCS12PasswordToBytes(password);

            PBEParametersGenerator pbeGen = new PKCS12ParametersGenerator(new SHA1Digest());
            pbeGen.init(passKey, salt, iterationCount);

            CipherParameters macParams;

            if (version != 2)
            {
                macParams = pbeGen.generateDerivedMacParameters(hMac.getMacSize());
            }
            else
            {
                macParams = pbeGen.generateDerivedMacParameters(hMac.getMacSize() * 8);
            }

            passKey.fill((byte)0);

            hMac.init(macParams);
            MacInputStream mIn = new MacInputStream(dIn, hMac);

            loadStore(mIn);

            // Finalise our mac calculation
            byte[] mac = new byte[hMac.getMacSize()];
            hMac.doFinal(mac, 0);

            // TODO Should this actually be reading the remainder of the stream?
            // Read the original mac from the stream
            byte[] oldMac = new byte[hMac.getMacSize()];
            dIn.readFully(oldMac);

            if (!Arrays.constantTimeAreEqual(mac, oldMac))
            {
                table.clear();
                throw new IOException("KeyStore integrity check failed.") {
        ;
            }
    }
    else        {
            loadStore(dIn);

            // TODO Should this actually be reading the remainder of the stream?
            // Parse the original mac from the stream too
            byte[] oldMac = new byte[hMac.getMacSize()];
            dIn.readFully(oldMac);
        }
    }

    public func engineStore(stream: OutputStream, password: Array<Rune>) {
    let dOut: DataOutputStream = DataOutputStream(stream)
    let salt: Array<Int8> = Array<Int8>(STORE_SALT_SIZE)
    let iterationCount: Int64 = MIN_ITERATIONS + (random.nextInt() & 0x3ff)
    random.nextBytes(salt)
    dOut.writeInt(version)
    dOut.writeInt(salt.size)
    dOut.write(salt)
    dOut.writeInt(iterationCount)
    let hMac: HMac = new HMac(new SHA1Digest())
    let mOut: MacOutputStream = MacOutputStream(hMac)
    let pbeGen: PBEParametersGenerator = new PKCS12ParametersGenerator(new SHA1Digest())
    let passKey: Array<Int8> = PBEParametersGenerator.PKCS12PasswordToBytes(password)
    pbeGen.init(passKey, salt, iterationCount)
    if (version < 2)        {
            hMac.init(pbeGen.generateDerivedMacParameters(hMac.getMacSize())) {
    }
    else        {
            hMac.init(pbeGen.generateDerivedMacParameters(hMac.getMacSize() * 8));
        }
    var i = 0
    while (i != passKey.size) {
        passKey[i] = 0
        i++
    }
    saveStore(new TeeOutputStream(dOut, mOut))
    let mac: Array<Int8> = Array<Int8>(hMac.getMacSize())
    hMac.doFinal(mac, 0)
    dOut.write(mac)
    dOut.close()
    }

    public func getCause(): Error {
    return cause
    }

}