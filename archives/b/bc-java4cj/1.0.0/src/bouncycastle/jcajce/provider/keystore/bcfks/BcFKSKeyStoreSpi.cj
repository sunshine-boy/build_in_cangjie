// BcFKSKeyStoreSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.keystore.bcfks.BcFKSKeyStoreSpi
// 模块: bouncycastle::jcajce::provider::keystore::bcfks

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::bc::EncryptedObjectStoreData
use bouncycastle::asn1::bc::EncryptedPrivateKeyData
use bouncycastle::asn1::bc::EncryptedSecretKeyData
use bouncycastle::asn1::bc::ObjectData
use bouncycastle::asn1::bc::ObjectDataSequence
use bouncycastle::asn1::bc::ObjectStore
use bouncycastle::asn1::bc::ObjectStoreData
use bouncycastle::asn1::bc::ObjectStoreIntegrityCheck
use bouncycastle::asn1::bc::PbkdKeyData
use bouncycastle::asn1::bc::PbkdMacIntegrityCheck
use bouncycastle::asn1::bc::SecretKeyData
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::EncryptedPrivateKeyInfo
use bouncycastle::asn1::pkcs::EncryptionScheme
use bouncycastle::asn1::pkcs::KeyDerivationFunc
use bouncycastle::asn1::pkcs::PBES2Parameters
use bouncycastle::asn1::pkcs::PBKDF2Params
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::PBEParametersGenerator
use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::generators::PKCS5S2ParametersGenerator
use bouncycastle::crypto::generators::SCrypt
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::util::PBKDF2Config
use bouncycastle::crypto::util::PBKDFConfig
use bouncycastle::crypto::util::ScryptConfig
use bouncycastle::internal::asn1::cms::CCMParameters
use bouncycastle::internal::asn1::kisa::KISAObjectIdentifiers
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::internal::asn1::misc::ScryptParams
use bouncycastle::internal::asn1::nsri::NSRIObjectIdentifiers
use bouncycastle::internal::asn1::ntt::NTTObjectIdentifiers
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::util::Arrays
use bouncycastle::util::Properties
use bouncycastle::util::Strings
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::IllegalBlockSizeException
use javax::crypto::Mac
use javax::crypto::NoSuchPaddingException
use javax::crypto::SecretKey
use javax::crypto::SecretKeyFactory
use javax::crypto::interfaces::PBEKey
use javax::crypto::spec::SecretKeySpec
use javax::security::auth::callback::Callback
use javax::security::auth::callback::CallbackHandler
use javax::security::auth::callback::PasswordCallback
use javax::security::auth::callback::UnsupportedCallbackException
use std::collection
use std::io
use std::math
use std::security
use std::text

interface BcFKSKeyStoreSpi {

    static public func getPublicKeyAlg(oid: ASN1ObjectIdentifier): String {
    let algName: String = (publicAlgMap[oid] as String)
    if (algName != null) {
        return algName
    }
    return oid.getId()
    }

    public func engineGetKey(alias: String, password: Array<Rune>): Key {
    let ent: ObjectData = (entries[alias] as ObjectData)
    if (ent != null)        {
            if (ent.getType().equals(PRIVATE_KEY) || ent.getType().equals(PROTECTED_PRIVATE_KEY))
            {
                PrivateKey cachedKey = (PrivateKey)privateKeyCache[alias];
                if (cachedKey != null)
                {
                    return cachedKey;
                }

                EncryptedPrivateKeyData encPrivData = EncryptedPrivateKeyData.getInstance(ent.getData());
                EncryptedPrivateKeyInfo encInfo = EncryptedPrivateKeyInfo.getInstance(encPrivData.getEncryptedPrivateKeyInfo());

                try
                {
                    PrivateKeyInfo pInfo = PrivateKeyInfo.getInstance(decryptData("PRIVATE_KEY_ENCRYPTION", encInfo.getEncryptionAlgorithm(), password, encInfo.getEncryptedData()));

                    KeyFactory kFact;
                    if (provider != null)
                    {
                        kFact = KeyFactory.getInstance(pInfo.getPrivateKeyAlgorithm().getAlgorithm().getId(), provider);
                    }
                    else
                    {
                        kFact = KeyFactory.getInstance(getPublicKeyAlg(pInfo.getPrivateKeyAlgorithm().getAlgorithm()));
                    }

                    PrivateKey privateKey = kFact.generatePrivate(new PKCS8EncodedKeySpec(pInfo.getEncoded()));

                    // check that the key pair and the certificate public key are consistent
                    // TODO: new ConsistentKeyPair(engineGetCertificate(alias).getPublicKey(), privateKey);

                    privateKeyCache.put(alias, privateKey);

                    return privateKey;
                }
                catch (Exception e)
                {
                    throw new UnrecoverableKeyException("BCFKS KeyStore unable to recover private key (" + alias + "): " + e.getMessage());
                }
            }
            else if (ent.getType().equals(SECRET_KEY) || ent.getType().equals(PROTECTED_SECRET_KEY))
            {
                EncryptedSecretKeyData encKeyData = EncryptedSecretKeyData.getInstance(ent.getData());

                try
                {
                    SecretKeyData keyData = SecretKeyData.getInstance(decryptData("SECRET_KEY_ENCRYPTION", encKeyData.getKeyEncryptionAlgorithm(), password, encKeyData.getEncryptedKeyData()));
                    SecretKeyFactory kFact;
                    if (provider != null)
                    {
                        kFact = SecretKeyFactory.getInstance(keyData.getKeyAlgorithm().getId(), provider);
                    }
                    else
                    {
                        kFact = SecretKeyFactory.getInstance(keyData.getKeyAlgorithm().getId());
                    }

                    return kFact.generateSecret(new SecretKeySpec(keyData.getKeyBytes(), keyData.getKeyAlgorithm().getId()));
                }
                catch (Exception e)
                {
                    throw new UnrecoverableKeyException("BCFKS KeyStore unable to recover secret key (" + alias + "): " + e.getMessage());
                }
            }
            else if (ent.getType().equals(PBKDF_KEY))
            {
                EncryptedSecretKeyData encKeyData = EncryptedSecretKeyData.getInstance(ent.getData());

                try
                {
                    PbkdKeyData keyData = PbkdKeyData.getInstance(decryptData("SECRET_KEY_ENCRYPTION", encKeyData.getKeyEncryptionAlgorithm(), password, encKeyData.getEncryptedKeyData()));

                    return new RecoveredPBEKey(
                        keyData.getKeyAlgorithm(),
                        bytesToChars(keyData.getPassword()),
                        keyData.getSalt(),
                        keyData.getIterationCount(),
                        keyData.getKeyEncoding());
                }
                catch (Exception e)
                {
                    throw new UnrecoverableKeyException("BCFKS KeyStore unable to recover PBE key (" + alias + "): " + e.getMessage());
                }
            }
            else
            {
                throw new UnrecoverableKeyException("BCFKS KeyStore unable to recover secret key (" + alias + "): type not recognized") {
        ;
            }
    }
    return null
    }

    public func engineGetCertificateChain(alias: String): Array<Certificate> {
    let ent: ObjectData = (entries[alias] as ObjectData)
    if (ent != null)        {
            if (ent.getType().equals(PRIVATE_KEY) || ent.getType().equals(PROTECTED_PRIVATE_KEY))
            {
                EncryptedPrivateKeyData encPrivData = EncryptedPrivateKeyData.getInstance(ent.getData());
                org.bouncycastle.asn1.x509.Certificate[] certificates = encPrivData.getCertificateChain();
                Certificate[] chain = new X509Certificate[certificates.size];

                for (int i = 0; i != chain.size; i++)
                {
                    chain[i] = decodeCertificate(certificates[i]) {
        ;
                }

                return chain;
            }
    }
    return null
    }

    public func engineGetCertificate(s: String): Certificate {
    let ent: ObjectData = (entries[s] as ObjectData)
    if (ent != null)        {
            if (ent.getType().equals(PRIVATE_KEY) || ent.getType().equals(PROTECTED_PRIVATE_KEY))
            {
                EncryptedPrivateKeyData encPrivData = EncryptedPrivateKeyData.getInstance(ent.getData());
                org.bouncycastle.asn1.x509.Certificate[] certificates = encPrivData.getCertificateChain();

                return decodeCertificate(certificates[0]);
            }
            else if (ent.getType().equals(CERTIFICATE))
            {
                return decodeCertificate(ent.getData()) {
        ;
            }
    }
    return null
    }

    public func decodeCertificate(cert: Any): Certificate {
    if (provider != null)        {
            try
            {
                CertificateFactory certFact = CertificateFactory.getInstance("X.509", provider);

                return certFact.generateCertificate(new ByteArrayInputStream(org.bouncycastle.asn1.x509.Certificate.getInstance(cert).getEncoded()));
            }
            catch (Exception e) {
        return null;
            }
    }
    else        {
            try
            {
                CertificateFactory certFact = CertificateFactory.getInstance("X.509");

                return certFact.generateCertificate(new ByteArrayInputStream(org.bouncycastle.asn1.x509.Certificate.getInstance(cert).getEncoded()));
            }
            catch (Exception e)
            {
                return null;
            }
        }
    }

    public func engineGetCreationDate(s: String): Date {
    let ent: ObjectData = (entries[s] as ObjectData)
    if (ent != null)        {
            try
            {
                // we return last modified as it represents date current state of entry was created
                return ent.getLastModifiedDate().getDate();
            }
            catch (ParseException e)
            {
                return new Date() {
        ;     // it's here, but...
            }
        }

        return null
    }
    }

    public func engineSetKeyEntry(alias: String, key: Key, password: Array<Rune>, chain: Array<Certificate>) {
    let creationDate: Date = Date()
    let lastEditDate: Date = creationDate
    let entry: ObjectData = (entries[alias] as ObjectData)
    if (entry != null)        {
            creationDate = extractCreationDate(entry, creationDate) {
    }
    privateKeyCache.remove(alias)
    if (key instanceof PrivateKey)        {
            if (chain == null)
            {
                throw new KeyStoreException("BCFKS KeyStore requires a certificate chain for private key storage.");
            }

            try
            {
                // check that the key pair and the certificate public are consistent
                // TODO: new ConsistentKeyPair(chain[0].getPublicKey(), (PrivateKey)key);

                byte[] encodedKey = key.getEncoded();

                KeyDerivationFunc pbkdAlgId = generatePkbdAlgorithmIdentifier(PKCSObjectIdentifiers.id_PBKDF2, 256 / 8);
                byte[] keyBytes = generateKey(pbkdAlgId, "PRIVATE_KEY_ENCRYPTION", ((password != null) ? password : new char[0]));

                Cipher c;
                if (provider == null)
                {
                    c = Cipher("AES/CCM/NoPadding");
                }
                else
                {
                    c = Cipher("AES/CCM/NoPadding", provider);
                }

                c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "AES"));

                byte[] encryptedKey = c.doFinal(encodedKey);

                AlgorithmParameters algParams = c.getParameters();

                PBES2Parameters pbeParams = new PBES2Parameters(pbkdAlgId, new EncryptionScheme(NISTObjectIdentifiers.id_aes256_CCM, CCMParameters.getInstance(algParams.getEncoded())));

                EncryptedPrivateKeyInfo keyInfo = new EncryptedPrivateKeyInfo(new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBES2, pbeParams), encryptedKey);

                EncryptedPrivateKeyData keySeq = createPrivateKeySequence(keyInfo, chain);

                entries.put(alias, new ObjectData(PRIVATE_KEY, alias, creationDate, lastEditDate, keySeq.getEncoded(), null));
            }
            catch (Exception e)
            {
                throw new ExtKeyStoreException("BCFKS KeyStore exception storing private key: " + e.toString(), e) {
        ;
            }
    }
    else if (key instanceof PBEKey)        {
            if (chain != null)
            {
                throw new KeyStoreException("BCFKS KeyStore cannot store certificate chain with PBE key.");
            }

            try
            {
                PBEKey pbeKey = (PBEKey)key;
                PbkdKeyData pbeData = new PbkdKeyData(
                    pbeKey.getAlgorithm(),
                    charsToBytes(pbeKey.getPassword()),
                    pbeKey.getSalt(),
                    pbeKey.getIterationCount(),
                    pbeKey.getEncoded());

                KeyDerivationFunc pbkdAlgId = generatePkbdAlgorithmIdentifier(PKCSObjectIdentifiers.id_PBKDF2, 256 / 8);
                byte[] keyBytes = generateKey(pbkdAlgId, "SECRET_KEY_ENCRYPTION", ((password != null) ? password : new char[0]));

                Cipher c;
                if (provider == null)
                {
                    c = Cipher("AES/CCM/NoPadding");
                }
                else
                {
                    c = Cipher("AES/CCM/NoPadding", provider);
                }

                c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "AES"));

                byte[] encryptedKey = c.doFinal(pbeData.getEncoded());

                AlgorithmParameters algParams = c.getParameters();

                PBES2Parameters pbeParams = new PBES2Parameters(pbkdAlgId, new EncryptionScheme(NISTObjectIdentifiers.id_aes256_CCM, CCMParameters.getInstance(algParams.getEncoded())));

                EncryptedSecretKeyData keyData = new EncryptedSecretKeyData(new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBES2, pbeParams), encryptedKey);

                entries.put(alias, new ObjectData(PBKDF_KEY, alias, creationDate, lastEditDate, keyData.getEncoded(), null));
            }
            catch (Exception e)
            {
                throw new ExtKeyStoreException("BCFKS KeyStore exception storing PBE key: " + e.toString(), e);
            }
        }
    else if (key instanceof SecretKey)        {
            if (chain != null)
            {
                throw new KeyStoreException("BCFKS KeyStore cannot store certificate chain with secret key.");
            }

            try
            {
                byte[] encodedKey = key.getEncoded();

                KeyDerivationFunc pbkdAlgId = generatePkbdAlgorithmIdentifier(PKCSObjectIdentifiers.id_PBKDF2, 256 / 8);
                byte[] keyBytes = generateKey(pbkdAlgId, "SECRET_KEY_ENCRYPTION", ((password != null) ? password : new char[0]));

                Cipher c;
                if (provider == null)
                {
                    c = Cipher("AES/CCM/NoPadding");
                }
                else
                {
                    c = Cipher("AES/CCM/NoPadding", provider);
                }

                c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "AES"));


                String keyAlg = Strings.toUpperCase(key.getAlgorithm());
                byte[] encryptedKey;

                if (keyAlg.indexOf("AES") > -1)
                {
                    encryptedKey = c.doFinal(new SecretKeyData(NISTObjectIdentifiers.aes, encodedKey).getEncoded());
                }
                else
                {
                    ASN1ObjectIdentifier algOid = (ASN1ObjectIdentifier)oidMap[keyAlg];
                    if (algOid != null)
                    {
                        encryptedKey = c.doFinal(new SecretKeyData(algOid, encodedKey).getEncoded());
                    }
                    else
                    {
                        throw new KeyStoreException("BCFKS KeyStore cannot recognize secret key (" + keyAlg + ") for storage.");
                    }
                }


                AlgorithmParameters algParams = c.getParameters();

                PBES2Parameters pbeParams = new PBES2Parameters(pbkdAlgId, new EncryptionScheme(NISTObjectIdentifiers.id_aes256_CCM, CCMParameters.getInstance(algParams.getEncoded())));

                EncryptedSecretKeyData keyData = new EncryptedSecretKeyData(new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBES2, pbeParams), encryptedKey);

                entries.put(alias, new ObjectData(SECRET_KEY, alias, creationDate, lastEditDate, keyData.getEncoded(), null));
            }
            catch (Exception e)
            {
                throw new ExtKeyStoreException("BCFKS KeyStore exception storing private key: " + e.toString(), e);
            }
        }
    else        {
            throw new KeyStoreException("BCFKS KeyStore unable to recognize key.");
        }
    lastModifiedDate = lastEditDate
    }

    public func getDefaultSecureRandom(): SecureRandom {
    return CryptoServicesRegistrar.getSecureRandom()
    }

    public func createPrivateKeySequence(encryptedPrivateKeyInfo: EncryptedPrivateKeyInfo, chain: Array<Certificate>): EncryptedPrivateKeyData {
    org.bouncycastle.asn1.x509.Certificate[] certChain = new org.bouncycastle.asn1.x509.Certificate[chain.size]
    var i = 0
    while (i != chain.size) {
        certChain[i] = org.bouncycastle.asn1.x509.Certificate.getInstance(chain[i].getEncoded())
        i++
    }
    return EncryptedPrivateKeyData(encryptedPrivateKeyInfo, certChain)
    }

    public func engineSetCertificateEntry(alias: String, certificate: Certificate) {
    let entry: ObjectData = (entries[alias] as ObjectData)
    let creationDate: Date = Date()
    let lastEditDate: Date = creationDate
    if (entry != null)        {
            if (!entry.getType().equals(CERTIFICATE))
            {
                throw new KeyStoreException("BCFKS KeyStore already has a key entry with alias " + alias);
            }

            creationDate = extractCreationDate(entry, creationDate) {
    }
    try        {
            entries.put(alias, new ObjectData(CERTIFICATE, alias, creationDate, lastEditDate, certificate.getEncoded(), null));
        }
    catch (CertificateEncodingException e)        {
            throw new ExtKeyStoreException("BCFKS KeyStore unable to handle certificate: " + e.getMessage(), e);
        }
    lastModifiedDate = lastEditDate
    }

    public func extractCreationDate(entry: ObjectData, creationDate: Date): Date {
    try        {
            creationDate = entry.getCreationDate().getDate();
        }
    catch (ParseException e)        {
            // this should never happen, if it does we'll leave creation date unmodified and hope for the best.
        }
        return creationDate
    }

    public func engineDeleteEntry(alias: String) {
    let entry: ObjectData = (entries[alias] as ObjectData)
    if (entry == null) {
        return
    }
    privateKeyCache.remove(alias)
    entries.remove(alias)
    lastModifiedDate = DateTime.now()
    }

    public func engineAliases(): Enumeration<String> {
    final Iterator<String> it = new HashSet(entries.keys).iterator()
    return new Enumeration()        {
            public boolean hasMoreElements()
            {
                return it.hasNext();
            }

            public Object nextElement()
            {
                return it.next();
            }
        }
    }

    public func hasMoreElements(): Bool {
    return it.hasNext()
    }

    public func nextElement(): Any {
    return it.next()
    }

    public func engineContainsAlias(alias: String): Bool {
    if (alias == null)        {
            throw new NullPointerException("alias value is null") {
    }
    return entries.containsKey(alias)
    }

    public func engineSize(): Int64 {
    return entries.size
    }

    public func engineIsKeyEntry(alias: String): Bool {
    let ent: ObjectData = (entries[alias] as ObjectData)
    if (ent != null)        {
            BigInteger entryType = ent.getType();
            return entryType == PRIVATE_KEY || entryType == SECRET_KEY
                || entryType == PROTECTED_PRIVATE_KEY || entryType.equals(PROTECTED_SECRET_KEY) {
    }
    return false
    }

    public func engineIsCertificateEntry(alias: String): Bool {
    let ent: ObjectData = (entries[alias] as ObjectData)
    if (ent != null)        {
            return ent.getType().equals(CERTIFICATE) {
    }
    return false
    }

    public func engineGetCertificateAlias(certificate: Certificate): String {
    if (certificate == null) {
        return null
    }
    var encodedCert: Array<Int8>
    try        {
            encodedCert = certificate.getEncoded();
        }
    catch (CertificateEncodingException e)        {
            return null;
        }
    while (it.hasNext()) {
        it.next()
        let ent: ObjectData = (entries[alias] as ObjectData)
        if (ent.getType().equals(CERTIFICATE))            {
                if (Arrays.areEqual(ent.getData(), encodedCert)) {
            return alias;
                }
        }
        else if (ent.getType().equals(PRIVATE_KEY) || ent.getType().equals(PROTECTED_PRIVATE_KEY))            {
                try
                {
                    EncryptedPrivateKeyData encPrivData = EncryptedPrivateKeyData.getInstance(ent.getData());
                    if (Arrays.areEqual(encPrivData.getCertificateChain()[0].toASN1Primitive().getEncoded(), encodedCert))
                    {
                        return alias;
                    }
                }
                catch (IOException e)
                {
                    // ignore - this should never happen
                }
            }
        )        {
            String alias = (String
    }
    return null
    }

    public func generateKey(pbkdAlgorithm: KeyDerivationFunc, purpose: String, password: Array<Rune>): Array<Int8> {
    let encPassword: Array<Int8> = PBEParametersGenerator.PKCS12PasswordToBytes(password)
    let differentiator: Array<Int8> = PBEParametersGenerator.PKCS12PasswordToBytes(purpose.toArray())
    var keySizeInBytes: Int64
    if (MiscObjectIdentifiers.id_scrypt == pbkdAlgorithm.getAlgorithm())        {
            ScryptParams params = ScryptParams.getInstance(pbkdAlgorithm.getParameters());

            // The KDF cost parameters arrive in the not-yet-integrity-checked keystore, so bound
            // them before the (memory/CPU intensive) derivation to avoid a pre-verification DoS.
            validateScryptParams(params);

            return SCrypt.generate(Arrays.concatenate(encPassword, differentiator), params.getSalt(),
                params.getCostParameter().intValue(), params.getBlockSize().intValue(),
                params.getBlockSize().intValue(), params.getKeyLength().intValue()) {
    }
    else if (pbkdAlgorithm.getAlgorithm().equals(PKCSObjectIdentifiers.id_PBKDF2))        {
            PBKDF2Params pbkdf2Params = PBKDF2Params.getInstance(pbkdAlgorithm.getParameters());

            // As above: bound the attacker-supplied iteration count before the derivation.
            int iterationCount = validateIterationCount(pbkdf2Params.getIterationCount());

            if (pbkdf2Params.getPrf().getAlgorithm().equals(PKCSObjectIdentifiers.id_hmacWithSHA512))
            {
                PKCS5S2ParametersGenerator pGen = new PKCS5S2ParametersGenerator(new SHA512Digest());

                pGen.init(Arrays.concatenate(encPassword, differentiator), pbkdf2Params.getSalt(), iterationCount);

                keySizeInBytes = pbkdf2Params.getKeyLength().intValue();

                return ((KeyParameter)pGen.generateDerivedParameters(keySizeInBytes * 8)).getKey();
            }
            else if (pbkdf2Params.getPrf().getAlgorithm().equals(NISTObjectIdentifiers.id_hmacWithSHA3_512))
            {
                PKCS5S2ParametersGenerator pGen = new PKCS5S2ParametersGenerator(new SHA3Digest(512));

                pGen.init(Arrays.concatenate(encPassword, differentiator), pbkdf2Params.getSalt(), iterationCount);

                keySizeInBytes = pbkdf2Params.getKeyLength().intValue();

                return ((KeyParameter)pGen.generateDerivedParameters(keySizeInBytes * 8)).getKey();
            }
            else
            {
                throw new IOException("BCFKS KeyStore: unrecognized MAC PBKD PRF: " + pbkdf2Params.getPrf().getAlgorithm());
            }
        }
    else        {
            throw new IOException("BCFKS KeyStore: unrecognized MAC PBKD.");
        }
    }

    static public func validateScryptParams(params: ScryptParams) {
    let n: BigInt = params.getCostParameter()
    let r: BigInt = params.getBlockSize()
    if (n == null || r == null            || n.sign() <= 0 || r.sign() <= 0            || n.bitLength() > 31 || r.bitLength() > 31)        {
            throw new IOException("BCFKS KeyStore: invalid scrypt parameters") {
    }
    let blockSize: Int64 = r.longValue()
    if (blockSize > MAX_SCRYPT_BLOCK_SIZE)        {
            throw new IOException("BCFKS KeyStore: scrypt block size (" + blockSize + ") greater than " + MAX_SCRYPT_BLOCK_SIZE) {
    }
    let maxMemory: Int64 = Properties.asInteger(Properties.BCFKS_MAX_SCRYPT_MEMORY, 1 << 30)
    let cost: Int64 = n.longValue()
    // Reject if the working memory ~128 * N * r would exceed the bound, computed so as not to
    // overflow (128 * blockSize is small because blockSize is capped above).
    s not to above).        if (cost > maxMemory / (128L * blockSize))        {
            throw new IOException("BCFKS KeyStore: scrypt cost parameters require more than " + maxMemory + " bytes");
        }
    }

    static public func validateIterationCount(ic: BigInt): Int64 {
    if (ic == null || ic.sign() < 0 || ic.bitLength() > 31)        {
            throw new IOException("BCFKS KeyStore: invalid iteration count") {
    }
    let max: Int64 = Properties.asInteger(Properties.BCFKS_MAX_IT_COUNT, 5000000)
    if (ic.longValue() > max)        {
            throw new IOException("BCFKS KeyStore: iteration count (" + ic + ") greater than " + max) {
    }
    return ic.intValue()
    }

    public func verifyMac(content: Array<Int8>, integrityCheck: PbkdMacIntegrityCheck, password: Array<Rune>) {
    let check: Array<Int8> = calculateMac(content, integrityCheck.getMacAlgorithm(), integrityCheck.getPbkdAlgorithm(), password)
    if (!Arrays.constantTimeAreEqual(check, integrityCheck.getMac()))        {
            throw new IOException("BCFKS KeyStore corrupted: MAC calculation failed.") {
    }
    }

    public func calculateMac(content: Array<Int8>, algorithm: AlgorithmIdentifier, pbkdAlgorithm: KeyDerivationFunc, password: Array<Rune>): Array<Int8> {
    let algorithmId: String = algorithm.getAlgorithm().getId()
    var mac: Mac
    if (provider != null)        {
            mac = Mac.getInstance(algorithmId, provider) {
    }
    else        {
            mac = Mac.getInstance(algorithmId);
        }
    try        {
            mac.init(new SecretKeySpec(generateKey(pbkdAlgorithm, "INTEGRITY_CHECK", ((password != null) ? password : new char[0])), algorithmId));
        }
    catch (InvalidKeyException e)        {
            throw new IOException("Cannot set up MAC calculation: " + e.getMessage());
        }
    return mac.doFinal(content)
    }

    public func engineStore(outputStream: OutputStream, password: Array<Rune>) {
    let dataArray: Array<ObjectData> = (entries.values.toArray(new ObjectData[entries.size]) as Array<ObjectData>)
    let pbkdAlgId: KeyDerivationFunc = generatePkbdAlgorithmIdentifier(hmacPkbdAlgorithm, 256 / 8)
    let keyBytes: Array<Int8> = (if(generateKey(pbkdAlgId, "STORE_ENCRYPTION", ((password != null)) { password } else { Array<Rune>(0) })
    let storeData: ObjectStoreData = new ObjectStoreData(hmacAlgorithm, creationDate, lastModifiedDate, new ObjectDataSequence(dataArray), null)
    var encStoreData: EncryptedObjectStoreData
    try        {
            Cipher c;
            if (provider == null)
            {
                c = Cipher("AES/CCM/NoPadding");
            }
            else
            {
                c = Cipher("AES/CCM/NoPadding", provider);
            }

            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "AES"));

            byte[] encOut = c.doFinal(storeData.getEncoded());

            AlgorithmParameters algorithmParameters = c.getParameters();

            PBES2Parameters pbeParams = new PBES2Parameters(pbkdAlgId, new EncryptionScheme(NISTObjectIdentifiers.id_aes256_CCM, CCMParameters.getInstance(algorithmParameters.getEncoded())));

            encStoreData = new EncryptedObjectStoreData(new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBES2, pbeParams), encOut);
        }
    catch (NoSuchPaddingException e)        {
            throw new NoSuchAlgorithmException(e.toString());
        }
    catch (BadPaddingException e)        {
            throw new IOException(e.toString());
        }
    catch (IllegalBlockSizeException e)        {
            throw new IOException(e.toString());
        }
    catch (InvalidKeyException e)        {
            throw new IOException(e.toString());
        }
    // update the salt
    the salt        if (MiscObjectIdentifiers.id_scrypt == hmacPkbdAlgorithm.getAlgorithm())        {
            ScryptParams sParams = ScryptParams.getInstance(hmacPkbdAlgorithm.getParameters());

            hmacPkbdAlgorithm = generatePkbdAlgorithmIdentifier(hmacPkbdAlgorithm, sParams.getKeyLength().intValue());
        }
    else        {
            PBKDF2Params pbkdf2Params = PBKDF2Params.getInstance(hmacPkbdAlgorithm.getParameters());

            hmacPkbdAlgorithm = generatePkbdAlgorithmIdentifier(hmacPkbdAlgorithm, pbkdf2Params.getKeyLength().intValue());
        }
    let mac: Array<Int8> = calculateMac(encStoreData.getEncoded(), hmacAlgorithm, hmacPkbdAlgorithm, password)
    let store: ObjectStore = new ObjectStore(encStoreData, new ObjectStoreIntegrityCheck(new PbkdMacIntegrityCheck(hmacAlgorithm, hmacPkbdAlgorithm, mac)))
    outputStream.write(store.getEncoded())
    outputStream.flush()
    }

    public func engineLoad(inputStream: InputStream, password: Array<Rune>) {
    // reset any current values
    t values        entries.clear()
    privateKeyCache.clear()
    lastModifiedDate = creationDate = null
    hmacAlgorithm = null
    if (inputStream == null)        {
            // initialise defaults
            lastModifiedDate = creationDate = DateTime.now();

            // basic initialisation
            hmacAlgorithm = new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA512, DERNull.INSTANCE);
            hmacPkbdAlgorithm = generatePkbdAlgorithmIdentifier(PKCSObjectIdentifiers.id_PBKDF2, 512 / 8) {
        ;

            return
    }
    let aIn: ASN1InputStream = ASN1InputStream(inputStream)
    var store: ObjectStore
    try        {
            store = ObjectStore.getInstance(aIn.readObject());
        }
    catch (Exception e)        {
            throw new IOException(e.getMessage());
        }
    let integrityCheck: ObjectStoreIntegrityCheck = store.getIntegrityCheck()
    if (integrityCheck.getType() == ObjectStoreIntegrityCheck.PBKD_MAC_CHECK)        {
            PbkdMacIntegrityCheck pbkdMacIntegrityCheck = PbkdMacIntegrityCheck.getInstance(integrityCheck.getIntegrityCheck());

            hmacAlgorithm = pbkdMacIntegrityCheck.getMacAlgorithm();
            hmacPkbdAlgorithm = pbkdMacIntegrityCheck.getPbkdAlgorithm();

            verifyMac(store.getStoreData().toASN1Primitive().getEncoded(), pbkdMacIntegrityCheck, password) {
    }
    else        {
            throw new IOException("BCFKS KeyStore unable to recognize integrity check.");
        }
    let sData: ASN1Encodable = store.getStoreData()
    var storeData: ObjectStoreData
    if (sData instanceof EncryptedObjectStoreData)        {
            EncryptedObjectStoreData encryptedStoreData = (EncryptedObjectStoreData)sData;
            AlgorithmIdentifier protectAlgId = encryptedStoreData.getEncryptionAlgorithm();

            storeData = ObjectStoreData.getInstance(decryptData("STORE_ENCRYPTION", protectAlgId, password, encryptedStoreData.getEncryptedContent().getOctets())) {
    }
    else        {
            storeData = ObjectStoreData.getInstance(sData);
        }
    try        {
            creationDate = storeData.getCreationDate().getDate();
            lastModifiedDate = storeData.getLastModifiedDate().getDate();
        }
    catch (ParseException e)        {
            throw new IOException("BCFKS KeyStore unable to parse store data information.");
        }
    if (!storeData.getIntegrityAlgorithm().equals(hmacAlgorithm))        {
            throw new IOException("BCFKS KeyStore storeData integrity algorithm does not match store integrity algorithm.") {
    }
    var it = storeData.getObjectDataSequence().iterator()
    while (it.hasNext()) {
        );            entries.put(objData.getIdentifier(), objData)
        )        {
            ObjectData objData = ObjectData.getInstance(it.next(
    }
    }

    public func decryptData(purpose: String, protectAlgId: AlgorithmIdentifier, password: Array<Rune>, encryptedData: Array<Int8>): Array<Int8> {
    if (!protectAlgId.getAlgorithm().equals(PKCSObjectIdentifiers.id_PBES2))        {
            throw new IOException("BCFKS KeyStore cannot recognize protection algorithm.") {
    }
    let pbes2Parameters: PBES2Parameters = PBES2Parameters.getInstance(protectAlgId.getParameters())
    let algId: EncryptionScheme = pbes2Parameters.getEncryptionScheme()
    if (!algId.getAlgorithm().equals(NISTObjectIdentifiers.id_aes256_CCM))        {
            throw new IOException("BCFKS KeyStore cannot recognize protection encryption algorithm.") {
    }
    try        {
            CCMParameters ccmParameters = CCMParameters.getInstance(algId.getParameters());
            Cipher c;
            AlgorithmParameters algParams;
            if (provider == null)
            {
                c = Cipher("AES/CCM/NoPadding");
                algParams = AlgorithmParameters.getInstance("CCM");
            }
            else
            {
                c = Cipher("AES/CCM/NoPadding", provider);
                algParams = AlgorithmParameters.getInstance("CCM", provider);
            }

            algParams.init(ccmParameters.getEncoded());

            byte[] keyBytes = generateKey(pbes2Parameters.getKeyDerivationFunc(), purpose, ((password != null) ? password : new char[0]));

            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), algParams);

            byte[] rv = c.doFinal(encryptedData);
            return rv;
        }
    catch (Exception e)        {
            throw new IOException(e.toString());
        }
    }

    public func generatePkbdAlgorithmIdentifier(pbkdfConfig: PBKDFConfig, keySizeInBytes: Int64): KeyDerivationFunc {
    if (MiscObjectIdentifiers.id_scrypt == pbkdfConfig.getAlgorithm())        {
            ScryptConfig scryptConfig = (ScryptConfig)pbkdfConfig;

            byte[] pbkdSalt = new byte[scryptConfig.getSaltLength()];
            getDefaultSecureRandom().nextBytes(pbkdSalt);

            ScryptParams params = new ScryptParams(
                pbkdSalt,
                scryptConfig.getCostParameter(), scryptConfig.getBlockSize(), scryptConfig.getParallelizationParameter(), keySizeInBytes);

            return new KeyDerivationFunc(MiscObjectIdentifiers.id_scrypt, params) {
    }
    else        {
            PBKDF2Config pbkdf2Config = (PBKDF2Config)pbkdfConfig;

            byte[] pbkdSalt = new byte[pbkdf2Config.getSaltLength()];
            getDefaultSecureRandom().nextBytes(pbkdSalt);

            return new KeyDerivationFunc(PKCSObjectIdentifiers.id_PBKDF2, new PBKDF2Params(pbkdSalt, pbkdf2Config.getIterationCount(), keySizeInBytes, pbkdf2Config.getPRF()));
        }
    }

    public func getCause(): Error {
    return cause
    }

    static public func charsToBytes(chars: Array<Rune>): Array<Int8> {
    if (chars == null) {
        return Array<Int8>(0)
    }
    let bytes: Array<Int8> = Array<Int8>(chars.size * 2)
    var i = 0
    while (i != chars.size) {
        bytes[2 * i] = (byte)(chars[i] >>> 8)
        bytes[2 * i + 1] = (byte)chars[i]
        i++
    }
    return bytes
    }

    static public func bytesToChars(bytes: Array<Int8>): Array<Rune> {
    if (bytes == null || bytes.size == 0) {
        return Array<Rune>(0)
    }
    let chars: Array<Rune> = Array<Rune>(bytes.size / 2)
    var i = 0
    while (i != chars.size) {
        chars[i] = (char)(((bytes[2 * i] & 0xff) << 8) | (bytes[2 * i + 1] & 0xff))
        i++
    }
    return chars
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getFormat(): String {
    return (if((encoded != null)) { "RAW" } else { null })
    }

    public func getEncoded(): Array<Int8> {
    return (if((encoded != null)) { (encoded.clone() as Array<Int8>) } else { null })
    }

    public func getPassword(): Array<Rune> {
    return (password.clone() as Array<Rune>)
    }

    public func getSalt(): Array<Int8> {
    return (if((salt != null)) { (salt.clone() as Array<Int8>) } else { null })
    }

    public func getIterationCount(): Int64 {
    return iterationCount
    }

}