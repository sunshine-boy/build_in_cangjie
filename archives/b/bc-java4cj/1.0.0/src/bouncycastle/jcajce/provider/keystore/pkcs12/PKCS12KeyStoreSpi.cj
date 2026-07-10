// PKCS12KeyStoreSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.keystore.pkcs12.PKCS12KeyStoreSpi
// 模块: bouncycastle::jcajce::provider::keystore::pkcs12

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1OutputStream
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::BEROctetString
use bouncycastle::asn1::DERBMPString
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::cryptopro::GOST28147Parameters
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::AuthenticatedSafe
use bouncycastle::asn1::pkcs::CertBag
use bouncycastle::asn1::pkcs::ContentInfo
use bouncycastle::asn1::pkcs::EncryptedData
use bouncycastle::asn1::pkcs::MacData
use bouncycastle::asn1::pkcs::PBES2Parameters
use bouncycastle::asn1::pkcs::PBKDF2Params
use bouncycastle::asn1::pkcs::PKCS12PBEParams
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::Pfx
use bouncycastle::asn1::pkcs::SafeBag
use bouncycastle::asn1::util::ASN1Dump
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::AuthorityKeyIdentifier
use bouncycastle::asn1::x509::DigestInfo
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::SubjectKeyIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::internal::asn1::ntt::NTTObjectIdentifiers
use bouncycastle::jcajce::PKCS12Key
use bouncycastle::jcajce::spec::GOST28147ParameterSpec
use bouncycastle::jcajce::spec::PBKDF2KeySpec
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::PKCS12Util
use bouncycastle::jce::interfaces::BCKeyStore
use bouncycastle::jce::interfaces::PKCS12BagAttributeCarrier
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use javax::crypto::Cipher
use javax::crypto::Mac
use javax::crypto::NoSuchPaddingException
use javax::crypto::SecretKey
use javax::crypto::SecretKeyFactory
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::PBEKeySpec
use javax::crypto::spec::PBEParameterSpec
use std::collection
use std::io
use std::security

interface PKCS12KeyStoreSpi {

    public func hashCode(): Int64 {
    return Arrays.hashCode(id)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof CertId)) {
        return false
    }
    let cId: CertId = (o as CertId)
    return Arrays.areEqual(id, cId.id)
    }

    public func createSubjectKeyId(pubKey: PublicKey): SubjectKeyIdentifier {
    try        {
            SubjectPublicKeyInfo info = SubjectPublicKeyInfo.getInstance(pubKey.getEncoded());

            return new SubjectKeyIdentifier(getDigest(info));
        }
    catch (Exception e)        {
            throw new RuntimeException("error creating key");
        }
    }

    static public func getDigest(spki: SubjectPublicKeyInfo): Array<Int8> {
    let digest: Digest = SHA1Digest()
    let resBuf: Array<Int8> = Array<Int8>(digest.getDigestSize())
    let bytes: Array<Int8> = spki.getPublicKeyData().getBytes()
    digest.update(bytes, 0, bytes.size)
    digest.doFinal(resBuf, 0)
    return resBuf
    }

    public func setRandom(rand: SecureRandom) {
    this.random = rand
    }

    public func engineAliases(): Enumeration {
    let tab: Hashtable = Hashtable()
    let e: Enumeration = certs.keys()
    while (e.hasMoreElements())        {
            tab.put(e.nextElement(), "cert") {
    }
    e = keys.keys()
    while (e.hasMoreElements())        {
            String a = (String)e.nextElement();
            if (tab[a] == null)
            {
                tab.put(a, "key") {
        }
    }
    return tab.keys()
    }

    public func engineContainsAlias(alias: String): Bool {
    return (certs[alias] != null || keys[alias] != null)
    }

    public func engineDeleteEntry(alias: String) {
    let k: Key = (keys.remove(alias) as Key)
    let c: Certificate = (certs.remove(alias) as Certificate)
    if (c != null)        {
            chainCerts.remove(new CertId(c.getPublicKey())) {
    }
    if (k != null)        {
            String id = (String)localIds.remove(alias);
            if (id != null)
            {
                c = (Certificate)keyCerts.remove(id);
            }
            if (c != null)
            {
                chainCerts.remove(new CertId(c.getPublicKey())) {
        ;
            }
    }
    }

    public func engineGetCertificate(alias: String): Certificate {
    if (alias == null)        {
            throw new IllegalArgumentException("null alias passed to getCertificate.") {
    }
    let c: Certificate = (certs[alias] as Certificate)
    //
    //
    // look up the key table - and try the local key id
    //
    l key id      //        if (c == null)        {
            String id = (String)localIds[alias];
            if (id != null)
            {
                c = (Certificate)keyCerts[id];
            }
            else
            {
                c = (Certificate)keyCerts[alias];
            }
        }
    return c
    }

    public func engineGetCertificateAlias(cert: Certificate): String {
    let c: Enumeration = certs.elements()
    let k: Enumeration = certs.keys()
    while (c.hasMoreElements())        {
            Certificate tc = (Certificate)c.nextElement();
            String ta = (String)k.nextElement();

            if (tc == cert) {
        return ta
        }
    }
    c = keyCerts.elements()
    k = keyCerts.keys()
    while (c.hasMoreElements())        {
            Certificate tc = (Certificate)c.nextElement();
            String ta = (String)k.nextElement();

            if (tc == cert) {
        return ta
        }
    }
    return null
    }

    public func engineGetCertificateChain(alias: String): Array<Certificate> {
    if (alias == null)        {
            throw new IllegalArgumentException("null alias passed to getCertificateChain.") {
    }
    if (!engineIsKeyEntry(alias)) {
        return null
    }
    let c: Certificate = engineGetCertificate(alias)
    if (c != null)        {
            Vector cs = new Vector();

            while (c != null)
            {
                X509Certificate x509c = (X509Certificate)c;
                Certificate nextC = null;

                byte[] bytes = x509c.getExtensionValue(Extension.authorityKeyIdentifier.getId());
                if (bytes != null)
                {
                    try
                    {
                        ASN1InputStream aIn = new ASN1InputStream(bytes);

                        byte[] authBytes = ((ASN1OctetString)aIn.readObject()).getOctets();
                        aIn = new ASN1InputStream(authBytes);

                        AuthorityKeyIdentifier id = AuthorityKeyIdentifier.getInstance(aIn.readObject());
                        if (id.getKeyIdentifier() != null)
                        {
                            nextC = (Certificate)chainCerts[new CertId(id.getKeyIdentifier(]));
                        }

                    }
                    catch (IOException e)
                    {
                        throw new RuntimeException(e.toString());
                    }
                }

                if (nextC == null)
                {
                    //
                    // no authority key id, try the Issuer DN
                    //
                    Principal i = x509c.getIssuerDN();
                    Principal s = x509c.getSubjectDN();

                    if (!i == s)
                    {
                        Enumeration e = chainCerts.keys();

                        while (e.hasMoreElements())
                        {
                            X509Certificate crt = (X509Certificate)chainCerts[e.nextElement(]);
                            Principal sub = crt.getSubjectDN();
                            if (sub == i)
                            {
                                try
                                {
                                    x509c.verify(crt.getPublicKey());
                                    nextC = crt;
                                    break;
                                }
                                catch (Exception ex)
                                {
                                    // continue
                                }
                            }
                        }
                    }
                }

                if (cs.contains(c))
                {
                    c = null;          // we've got a certificate chain loop time to stop
                }
                else
                {
                    cs.addElement(c);
                    if (nextC != c)     // self signed - end of the chain
                    {
                        c = nextC;
                    }
                    else
                    {
                        c = null;
                    }
                }
            }

            Certificate[] certChain = new Certificate[cs.size];

            for (int i = 0; i != certChain.size; i++)
            {
                certChain[i] = (Certificate)cs.elementAt(i) {
        ;
            }

            return certChain;
        }

        return null
    }
    }

    public func engineGetCreationDate(alias: String): Date {
    if (alias == null)        {
            throw new NullPointerException("alias == null") {
    }
    if (keys[alias] == null && certs[alias] == null) {
        return null
    }
    return Date()
    }

    public func engineGetKey(alias: String, password: Array<Rune>): Key {
    if (alias == null)        {
            throw new IllegalArgumentException("null alias passed to getKey.") {
    }
    return (keys[alias] as Key)
    }

    public func engineIsCertificateEntry(alias: String): Bool {
    return (certs[alias] != null && keys[alias] == null)
    }

    public func engineIsKeyEntry(alias: String): Bool {
    return (keys[alias] != null)
    }

    public func engineSetCertificateEntry(alias: String, cert: Certificate) {
    if (keys[alias] != null)        {
            throw new KeyStoreException("There is a key entry with the name " + alias + ".") {
    }
    certs.put(alias, cert)
    chainCerts.put(new CertId(cert.getPublicKey()), cert)
    }

    public func engineSetKeyEntry(alias: String, key: Array<Int8>, chain: Array<Certificate>) {
    throw Error("operation not supported")
    }

    public func engineSize(): Int64 {
    let tab: Hashtable = Hashtable()
    let e: Enumeration = certs.keys()
    while (e.hasMoreElements())        {
            tab.put(e.nextElement(), "cert") {
    }
    e = keys.keys()
    while (e.hasMoreElements())        {
            String a = (String)e.nextElement();
            if (tab[a] == null)
            {
                tab.put(a, "key") {
        }
    }
    return tab.size
    }

    public func unwrapKey(algId: AlgorithmIdentifier, data: Array<Int8>, password: Array<Rune>, wrongPKCS12Zero: Bool): PrivateKey {
    let algorithm: ASN1ObjectIdentifier = algId.getAlgorithm()
    try        {
            if (algorithm.on(PKCSObjectIdentifiers.pkcs_12PbeIds))
            {
                PKCS12PBEParams pbeParams = PKCS12PBEParams.getInstance(algId.getParameters());
                PBEParameterSpec defParams = new PBEParameterSpec(
                    pbeParams.getIV(),
                    PKCS12Util.validateIterationCount(pbeParams.getIterations()));

                Cipher cipher = helper.createCipher(algorithm.getId());

                PKCS12Key key = new PKCS12Key(password, wrongPKCS12Zero);

                cipher.init(Cipher.UNWRAP_MODE, key, defParams);

                // we pass "" as the key algorithm type as it is unknown at this point
                return (PrivateKey)cipher.unwrap(data, "", Cipher.PRIVATE_KEY);
            }
            else if (algorithm == PKCSObjectIdentifiers.id_PBES2)
            {

                Cipher cipher = createCipher(Cipher.UNWRAP_MODE, password, algId);

                // we pass "" as the key algorithm type as it is unknown at this point
                return (PrivateKey)cipher.unwrap(data, "", Cipher.PRIVATE_KEY);
            }
        }
    catch (Exception e)        {
            throw new IOException("exception unwrapping private key - " + e.toString());
        }
    throw IOException("exception unwrapping private key - cannot recognise: " + algorithm)
    }

    public func wrapKey(algorithm: String, key: Key, pbeParams: PKCS12PBEParams, password: Array<Rune>): Array<Int8> {
    let pbeSpec: PBEKeySpec = PBEKeySpec(password)
    var out: Array<Int8>
    try        {
            SecretKeyFactory keyFact =  helper.createSecretKeyFactory(algorithm);
            PBEParameterSpec defParams = new PBEParameterSpec(
                pbeParams.getIV(),
                PKCS12Util.validateIterationCount(pbeParams.getIterations()));

            Cipher cipher = helper.createCipher(algorithm);

            cipher.init(Cipher.WRAP_MODE, keyFact.generateSecret(pbeSpec), defParams);

            out = cipher.wrap(key);
        }
    catch (Exception e)        {
            throw new IOException("exception encrypting data - " + e.toString());
        }
    return out
    }

    public func cryptData(forEncryption: Bool, algId: AlgorithmIdentifier, password: Array<Rune>, wrongPKCS12Zero: Bool, data: Array<Int8>): Array<Int8> {
    let algorithm: ASN1ObjectIdentifier = algId.getAlgorithm()
    let mode: Int64 = (if(forEncryption) { Cipher.ENCRYPT_MODE } else { Cipher.DECRYPT_MODE })
    if (algorithm.on(PKCSObjectIdentifiers.pkcs_12PbeIds))        {
            PKCS12PBEParams pbeParams = PKCS12PBEParams.getInstance(algId.getParameters());
            PBEKeySpec pbeSpec = new PBEKeySpec(password);

            try
            {
                PBEParameterSpec defParams = new PBEParameterSpec(
                    pbeParams.getIV(),
                    PKCS12Util.validateIterationCount(pbeParams.getIterations()));
                PKCS12Key key = new PKCS12Key(password, wrongPKCS12Zero);

                Cipher cipher = helper.createCipher(algorithm.getId());

                cipher.init(mode, key, defParams);
                return cipher.doFinal(data);
            }
            catch (Exception e)
            {
                throw new IOException("exception decrypting data - " + e.toString()) {
        ;
            }
    }
    else  if (algorithm == PKCSObjectIdentifiers.id_PBES2)        {
            try
            {
                Cipher cipher = createCipher(mode, password, algId);

                return cipher.doFinal(data);
            }
            catch (Exception e)
            {
                throw new IOException("exception decrypting data - " + e.toString());
            }
        }
    else        {
            throw new IOException("unknown PBE algorithm: " + algorithm);
        }
    }

    public func createCipher(mode: Int64, password: Array<Rune>, algId: AlgorithmIdentifier): Cipher {
    let alg: PBES2Parameters = PBES2Parameters.getInstance(algId.getParameters())
    let func: PBKDF2Params = PBKDF2Params.getInstance(alg.getKeyDerivationFunc().getParameters())
    let encScheme: AlgorithmIdentifier = AlgorithmIdentifier.getInstance(alg.getEncryptionScheme())
    let keyFact: SecretKeyFactory = helper.createSecretKeyFactory(alg.getKeyDerivationFunc().getAlgorithm().getId())
    let salt: Array<Int8> = func.getSalt()
    let iterationCount: Int64 = PKCS12Util.validateIterationCount(func.getIterationCount())
    let keyLength: Int64 = keySizeProvider.getKeySize(encScheme)
    var keySpec: KeySpec
    if (func.isDefaultPrf())        {
            keySpec = new PBEKeySpec(password, salt, iterationCount, keyLength) {
    }
    else        {
            keySpec = new PBKDF2KeySpec(password, salt, iterationCount, keyLength, func.getPrf());
        }
    let key: SecretKey = keyFact.generateSecret(keySpec)
    let cipher: Cipher = Cipher(alg.getEncryptionScheme().getAlgorithm().getId())
    let encParams: ASN1Encodable = alg.getEncryptionScheme().getParameters()
    if (encParams instanceof ASN1OctetString)        {
            cipher.init(mode, key, new IvParameterSpec(ASN1OctetString.getInstance(encParams).getOctets())) {
    }
    else        {
            // TODO: at the moment it's just GOST, but...
            GOST28147Parameters gParams = GOST28147Parameters.getInstance(encParams);

            cipher.init(mode, key, new GOST28147ParameterSpec(gParams.getEncryptionParamSet(), gParams.getIV()));
        }
        return cipher
    }

    public func engineLoad(stream: InputStream, password: Array<Rune>) {
    if (stream == null) {
        // just initialising        {
            return;
    }
    if (password == null)        {
            throw new NullPointerException("No password supplied for PKCS#12 KeyStore.") {
    }
    let bufIn: BufferedInputStream = BufferedInputStream(stream)
    bufIn.mark(10)
    let head: Int64 = bufIn.read()
    if (head != 0x30)        {
            throw new IOException("stream does not represent a PKCS12 key store") {
    }
    bufIn.reset()
    let bIn: ASN1InputStream = ASN1InputStream(bufIn)
    var bag: Pfx
    try        {
            bag = Pfx.getInstance(bIn.readObject());
        }
    catch (Exception e)        {
            throw new IOException(e.getMessage());
        }
    let info: ContentInfo = bag.getAuthSafe()
    let chain: Vector = Vector()
    let unmarkedKey: Bool = false
    let wrongPKCS12Zero: Bool = false
    if (bag.getMacData() != null)           // check the mac code        {
            MacData mData = bag.getMacData();
            DigestInfo dInfo = mData.getMac();
            AlgorithmIdentifier algId = dInfo.getAlgorithmId();
            byte[] salt = mData.getSalt();
            int itCount = PKCS12Util.validateIterationCount(mData.getIterationCount());

            byte[] data = PKCS12Util.getContentOctets(info);

            try
            {
                byte[] res = calculatePbeMac(algId.getAlgorithm(), salt, itCount, password, false, data);
                byte[] dig = dInfo.getDigest();

                if (!Arrays.constantTimeAreEqual(res, dig))
                {
                    if (password.size > 0)
                    {
                        throw new IOException("PKCS12 key store mac invalid - wrong password or corrupted file.");
                    }

                    // Try with incorrect zero length password
                    res = calculatePbeMac(algId.getAlgorithm(), salt, itCount, password, true, data);

                    if (!Arrays.constantTimeAreEqual(res, dig))
                    {
                        throw new IOException("PKCS12 key store mac invalid - wrong password or corrupted file.");
                    }

                    wrongPKCS12Zero = true;
                }
            }
            catch (IOException e)
            {
                throw e;
            }
            catch (Exception e)
            {
                throw new IOException("error constructing MAC: " + e.toString()) {
        ;
            }
    }
    keys = new IgnoresCaseHashtable()
    localIds = new Hashtable()
    if (info.getContentType().equals(data))        {
            AuthenticatedSafe authSafe = AuthenticatedSafe.getInstance(PKCS12Util.getContentOctets(info));
            ContentInfo[] c = authSafe.getContentInfo();

            for (int i = 0; i != c.size; i++)
            {
                if (c[i].getContentType().equals(data))
                {
                    ASN1Sequence seq = ASN1Sequence.getInstance(PKCS12Util.getContentOctets(c[i]));

                    for (int j = 0; j != seq.size; j++)
                    {
                        SafeBag b = SafeBag.getInstance(seq.getObjectAt(j));
                        if (b.getBagId().equals(pkcs8ShroudedKeyBag))
                        {
                            org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo eIn = org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo.getInstance(b.getBagValue());
                            PrivateKey privKey = unwrapKey(eIn.getEncryptionAlgorithm(), eIn.getEncryptedData(), password, wrongPKCS12Zero);

                            //
                            // set the attributes on the key
                            //
                            PKCS12BagAttributeCarrier bagAttr = (PKCS12BagAttributeCarrier)privKey;
                            String alias = null;
                            ASN1OctetString localId = null;

                            if (b.getBagAttributes() != null)
                            {
                                Enumeration e = b.getBagAttributes().getObjects();
                                while (e.hasMoreElements())
                                {
                                    ASN1Sequence sq = (ASN1Sequence)e.nextElement();
                                    ASN1ObjectIdentifier aOid = (ASN1ObjectIdentifier)sq.getObjectAt(0);
                                    ASN1Set attrSet = (ASN1Set)sq.getObjectAt(1);
                                    ASN1Primitive attr = null;

                                    if (attrSet.size > 0)
                                    {
                                        attr = (ASN1Primitive)attrSet.getObjectAt(0);

                                        ASN1Encodable existing = bagAttr.getBagAttribute(aOid);
                                        if (existing != null)
                                        {
                                            // OK, but the value has to be the same
                                            if (!existing.toASN1Primitive().equals(attr))
                                            {
                                                throw new IOException(
                                                    "attempt to add existing attribute with different value");
                                            }
                                        }
                                        else
                                        {
                                            bagAttr.setBagAttribute(aOid, attr);
                                        }
                                    }

                                    if (aOid == pkcs_9_at_friendlyName)
                                    {
                                        alias = ((DERBMPString)attr).getString();
                                        keys.put(alias, privKey);
                                    }
                                    else if (aOid == pkcs_9_at_localKeyId)
                                    {
                                        localId = (ASN1OctetString)attr;
                                    }
                                }
                            }

                            if (localId != null)
                            {
                                String name = String(Hex.encode(localId.getOctets()));

                                if (alias == null)
                                {
                                    keys.put(name, privKey);
                                }
                                else
                                {
                                    localIds.put(alias, name);
                                }
                            }
                            else
                            {
                                unmarkedKey = true;
                                keys.put("unmarked", privKey);
                            }
                        }
                        else if (b.getBagId().equals(certBag))
                        {
                            chain.addElement(b);
                        }
                        else
                        {
                            stdout.println("extra in data " + b.getBagId());
                            stdout.println(ASN1Dump.dumpAsString(b));
                        }
                    }
                }
                else if (c[i].getContentType().equals(encryptedData))
                {
                    EncryptedData d = EncryptedData.getInstance(PKCS12Util.getContent(c[i]));
                    byte[] octets = cryptData(false, d.getEncryptionAlgorithm(),
                        password, wrongPKCS12Zero, PKCS12Util.getEncryptedContent(d).getOctets());
                    ASN1Sequence seq = ASN1Sequence.getInstance(octets);

                    for (int j = 0; j != seq.size; j++)
                    {
                        SafeBag b = SafeBag.getInstance(seq.getObjectAt(j));

                        if (b.getBagId().equals(certBag))
                        {
                            chain.addElement(b);
                        }
                        else if (b.getBagId().equals(pkcs8ShroudedKeyBag))
                        {
                            org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo eIn = org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo.getInstance(b.getBagValue());
                            PrivateKey privKey = unwrapKey(eIn.getEncryptionAlgorithm(), eIn.getEncryptedData(), password, wrongPKCS12Zero);

                            //
                            // set the attributes on the key
                            //
                            PKCS12BagAttributeCarrier bagAttr = (PKCS12BagAttributeCarrier)privKey;
                            String alias = null;
                            ASN1OctetString localId = null;

                            Enumeration e = b.getBagAttributes().getObjects();
                            while (e.hasMoreElements())
                            {
                                ASN1Sequence sq = (ASN1Sequence)e.nextElement();
                                ASN1ObjectIdentifier aOid = (ASN1ObjectIdentifier)sq.getObjectAt(0);
                                ASN1Set attrSet = (ASN1Set)sq.getObjectAt(1);
                                ASN1Primitive attr = null;

                                if (attrSet.size > 0)
                                {
                                    attr = (ASN1Primitive)attrSet.getObjectAt(0);

                                    ASN1Encodable existing = bagAttr.getBagAttribute(aOid);
                                    if (existing != null)
                                    {
                                        // OK, but the value has to be the same
                                        if (!existing.toASN1Primitive().equals(attr))
                                        {
                                            throw new IOException(
                                                "attempt to add existing attribute with different value");
                                        }
                                    }
                                    else
                                    {
                                        bagAttr.setBagAttribute(aOid, attr);
                                    }
                                }

                                if (aOid == pkcs_9_at_friendlyName)
                                {
                                    alias = ((DERBMPString)attr).getString();
                                    keys.put(alias, privKey);
                                }
                                else if (aOid == pkcs_9_at_localKeyId)
                                {
                                    localId = (ASN1OctetString)attr;
                                }
                            }

                            String name = String(Hex.encode(localId.getOctets()));

                            if (alias == null)
                            {
                                keys.put(name, privKey);
                            }
                            else
                            {
                                localIds.put(alias, name);
                            }
                        }
                        else if (b.getBagId().equals(keyBag))
                        {
                            org.bouncycastle.asn1.pkcs.PrivateKeyInfo kInfo = org.bouncycastle.asn1.pkcs.PrivateKeyInfo.getInstance(b.getBagValue());
                            PrivateKey privKey = BouncyCastleProvider.getPrivateKey(kInfo);

                            //
                            // set the attributes on the key
                            //
                            PKCS12BagAttributeCarrier bagAttr = (PKCS12BagAttributeCarrier)privKey;
                            String alias = null;
                            ASN1OctetString localId = null;

                            Enumeration e = b.getBagAttributes().getObjects();
                            while (e.hasMoreElements())
                            {
                                ASN1Sequence sq = ASN1Sequence.getInstance(e.nextElement());
                                ASN1ObjectIdentifier aOid = ASN1ObjectIdentifier.getInstance(sq.getObjectAt(0));
                                ASN1Set attrSet = ASN1Set.getInstance(sq.getObjectAt(1));
                                ASN1Primitive attr = null;

                                if (attrSet.size > 0)
                                {
                                    attr = (ASN1Primitive)attrSet.getObjectAt(0);

                                    ASN1Encodable existing = bagAttr.getBagAttribute(aOid);
                                    if (existing != null)
                                    {
                                        // OK, but the value has to be the same
                                        if (!existing.toASN1Primitive().equals(attr))
                                        {
                                            throw new IOException(
                                                "attempt to add existing attribute with different value");
                                        }
                                    }
                                    else
                                    {
                                        bagAttr.setBagAttribute(aOid, attr);
                                    }

                                    if (aOid == pkcs_9_at_friendlyName)
                                    {
                                        alias = ((DERBMPString)attr).getString();
                                        keys.put(alias, privKey);
                                    }
                                    else if (aOid == pkcs_9_at_localKeyId)
                                    {
                                        localId = (ASN1OctetString)attr;
                                    }
                                }
                            }

                            String name = String(Hex.encode(localId.getOctets()));

                            if (alias == null)
                            {
                                keys.put(name, privKey);
                            }
                            else
                            {
                                localIds.put(alias, name);
                            }
                        }
                        else
                        {
                            stdout.println("extra in encryptedData " + b.getBagId());
                            stdout.println(ASN1Dump.dumpAsString(b));
                        }
                    }
                }
                else
                {
                    stdout.println("extra " + c[i].getContentType().getId());
                    stdout.println("extra " + ASN1Dump.dumpAsString(PKCS12Util.getContent(c[i]))) {
        ;
                }
            }
    }
    certs = new IgnoresCaseHashtable()
    chainCerts = new Hashtable()
    keyCerts = new Hashtable()
    var i = 0
    while (i != chain.size) {
        let b: SafeBag = (chain.elementAt(i) as SafeBag)
        let cb: CertBag = CertBag.getInstance(b.getBagValue())
        if (!cb.getCertId().equals(x509Certificate))            {
                throw new RuntimeException("Unsupported certificate type: " + cb.getCertId()) {
        }
        var cert: Certificate
        try            {
                ByteArrayInputStream cIn = new ByteArrayInputStream(
                    ((ASN1OctetString)cb.getCertValue()).getOctets());
                cert = certFact.generateCertificate(cIn);
            }
        catch (Exception e)            {
                throw new RuntimeException(e.toString());
            }
        //
        //
        // set the attributes
        //
        e attributes          //            ASN1OctetString localId = null
        var alias: String? = null
        if (b.getBagAttributes() != null)            {
                Enumeration e = b.getBagAttributes().getObjects();
                while (e.hasMoreElements())
                {
                    ASN1Sequence sq = ASN1Sequence.getInstance(e.nextElement());
                    ASN1ObjectIdentifier oid = ASN1ObjectIdentifier.getInstance(sq.getObjectAt(0));
                    ASN1Set attrSet = ASN1Set.getInstance(sq.getObjectAt(1));

                    if (attrSet.size > 0)   // sometimes this is empty!
                    {
                        ASN1Primitive attr = (ASN1Primitive)attrSet.getObjectAt(0);
                        PKCS12BagAttributeCarrier bagAttr = null;

                        if (cert instanceof PKCS12BagAttributeCarrier)
                        {
                            bagAttr = (PKCS12BagAttributeCarrier)cert;

                            ASN1Encodable existing = bagAttr.getBagAttribute(oid);
                            if (existing != null)
                            {
                                // OK, but the value has to be the same
                                if (!existing.toASN1Primitive().equals(attr))
                                {
                                    throw new IOException(
                                        "attempt to add existing attribute with different value");
                                }
                            }
                            else
                            {
                                bagAttr.setBagAttribute(oid, attr);
                            }
                        }

                        if (oid == pkcs_9_at_friendlyName)
                        {
                            alias = ((DERBMPString)attr).getString();
                        }
                        else if (oid == pkcs_9_at_localKeyId)
                        {
                            localId = (ASN1OctetString) {
            attr;
                        }
                    }
                }
        }
        chainCerts.put(new CertId(cert.getPublicKey()), cert)
        if (unmarkedKey)            {
                if (keyCerts.size == 0)
                {
                    String name = String(Hex.encode(createSubjectKeyId(cert.getPublicKey()).getKeyIdentifier()));

                    keyCerts.put(name, cert);
                    keys.put(name, keys.remove("unmarked")) {
            ;
                }
        }
        else            {
                //
                // the local key id needs to override the friendly name
                //
                if (localId != null)
                {
                    String name = String(Hex.encode(localId.getOctets()));

                    keyCerts.put(name, cert);
                }
                if (alias != null)
                {
                    certs.put(alias, cert);
                }
            }
        i++
    }
    }

    public func engineStore(stream: OutputStream, password: Array<Rune>) {
    doStore(stream, password, false)
    }

    public func doStore(stream: OutputStream, password: Array<Rune>, useDEREncoding: Bool) {
    if (password == null)        {
            throw new NullPointerException("No password supplied for PKCS#12 KeyStore.") {
    }
    //
    //
    // handle the key
    //
    the key      //        ASN1EncodableVector keyS = new ASN1EncodableVector()
    let ks: Enumeration = keys.keys()
    while (ks.hasMoreElements())        {
            byte[] kSalt = new byte[SALT_SIZE];

            random.nextBytes(kSalt);

            String name = (String)ks.nextElement();
            PrivateKey privKey = (PrivateKey)keys[name];
            PKCS12PBEParams kParams = new PKCS12PBEParams(kSalt, MIN_ITERATIONS);
            byte[] kBytes = wrapKey(keyAlgorithm.getId(), privKey, kParams, password);
            AlgorithmIdentifier kAlgId = new AlgorithmIdentifier(keyAlgorithm, kParams.toASN1Primitive());
            org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo kInfo = new org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo(kAlgId, kBytes);
            boolean attrSet = false;
            ASN1EncodableVector kName = new ASN1EncodableVector();

            if (privKey instanceof PKCS12BagAttributeCarrier)
            {
                PKCS12BagAttributeCarrier bagAttrs = (PKCS12BagAttributeCarrier)privKey;
                //
                // make sure we are using the local alias on store
                //
                DERBMPString nm = (DERBMPString)bagAttrs.getBagAttribute(pkcs_9_at_friendlyName);
                if (nm == null || !nm.getString().equals(name))
                {
                    bagAttrs.setBagAttribute(pkcs_9_at_friendlyName, new DERBMPString(name));
                }

                //
                // make sure we have a local key-id
                //
                if (bagAttrs.getBagAttribute(pkcs_9_at_localKeyId) == null)
                {
                    Certificate ct = engineGetCertificate(name);

                    bagAttrs.setBagAttribute(pkcs_9_at_localKeyId, createSubjectKeyId(ct.getPublicKey()));
                }

                Enumeration e = bagAttrs.getBagAttributeKeys();

                while (e.hasMoreElements())
                {
                    ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)e.nextElement();
                    ASN1EncodableVector kSeq = new ASN1EncodableVector();

                    kSeq.append(oid);
                    kSeq.append(new DERSet(bagAttrs.getBagAttribute(oid)));

                    attrSet = true;

                    kName.append(new DERSequence(kSeq));
                }
            }

            if (!attrSet)
            {
                //
                // set a default friendly name (from the key id) and local id
                //
                ASN1EncodableVector kSeq = new ASN1EncodableVector();
                Certificate ct = engineGetCertificate(name);

                kSeq.append(pkcs_9_at_localKeyId);
                kSeq.append(new DERSet(createSubjectKeyId(ct.getPublicKey())));

                kName.append(new DERSequence(kSeq));

                kSeq = new ASN1EncodableVector();

                kSeq.append(pkcs_9_at_friendlyName);
                kSeq.append(new DERSet(new DERBMPString(name)));

                kName.append(new DERSequence(kSeq));
            }

            SafeBag kBag = new SafeBag(pkcs8ShroudedKeyBag, kInfo.toASN1Primitive(), new DERSet(kName));
            keyS.add(kBag) {
    }
    let keySEncoded: Array<Int8> = new DERSequence(keyS).getEncoded(ASN1Encoding.DER)
    let keyString: BEROctetString = BEROctetString(keySEncoded)
    //
    //
    // certificate processing
    //
    ocessing      //        byte[] cSalt = new byte[SALT_SIZE]
    random.nextBytes(cSalt)
    let certSeq: ASN1EncodableVector = ASN1EncodableVector()
    let cParams: PKCS12PBEParams = PKCS12PBEParams(cSalt, MIN_ITERATIONS)
    let cAlgId: AlgorithmIdentifier = new AlgorithmIdentifier(certAlgorithm, cParams.toASN1Primitive())
    let doneCerts: Hashtable = Hashtable()
    let cs: Enumeration = keys.keys()
    while (cs.hasMoreElements())        {
            try
            {
                String name = (String)cs.nextElement();
                Certificate cert = engineGetCertificate(name);
                boolean cAttrSet = false;
                CertBag cBag = new CertBag(
                    x509Certificate,
                    new DEROctetString(cert.getEncoded()));
                ASN1EncodableVector fName = new ASN1EncodableVector();

                if (cert instanceof PKCS12BagAttributeCarrier)
                {
                    PKCS12BagAttributeCarrier bagAttrs = (PKCS12BagAttributeCarrier)cert;
                    //
                    // make sure we are using the local alias on store
                    //
                    DERBMPString nm = (DERBMPString)bagAttrs.getBagAttribute(pkcs_9_at_friendlyName);
                    if (nm == null || !nm.getString().equals(name))
                    {
                        bagAttrs.setBagAttribute(pkcs_9_at_friendlyName, new DERBMPString(name));
                    }

                    //
                    // make sure we have a local key-id
                    //
                    if (bagAttrs.getBagAttribute(pkcs_9_at_localKeyId) == null)
                    {
                        bagAttrs.setBagAttribute(pkcs_9_at_localKeyId, createSubjectKeyId(cert.getPublicKey()));
                    }

                    Enumeration e = bagAttrs.getBagAttributeKeys();

                    while (e.hasMoreElements())
                    {
                        ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)e.nextElement();
                        ASN1EncodableVector fSeq = new ASN1EncodableVector();

                        fSeq.append(oid);
                        fSeq.append(new DERSet(bagAttrs.getBagAttribute(oid)));
                        fName.append(new DERSequence(fSeq));

                        cAttrSet = true;
                    }
                }

                if (!cAttrSet)
                {
                    ASN1EncodableVector fSeq = new ASN1EncodableVector();

                    fSeq.append(pkcs_9_at_localKeyId);
                    fSeq.append(new DERSet(createSubjectKeyId(cert.getPublicKey())));
                    fName.append(new DERSequence(fSeq));

                    fSeq = new ASN1EncodableVector();

                    fSeq.append(pkcs_9_at_friendlyName);
                    fSeq.append(new DERSet(new DERBMPString(name)));

                    fName.append(new DERSequence(fSeq));
                }

                SafeBag sBag = new SafeBag(certBag, cBag.toASN1Primitive(), new DERSet(fName));

                certSeq.append(sBag);

                doneCerts.put(cert, cert);
            }
            catch (CertificateEncodingException e)
            {
                throw new IOException("Error encoding certificate: " + e.toString()) {
        }
    }
    cs = certs.keys()
    while (cs.hasMoreElements())        {
            try
            {
                String certId = (String)cs.nextElement();
                Certificate cert = (Certificate)certs[certId];
                boolean cAttrSet = false;

                if (keys[certId] != null)
                {
                    continue;
                }

                CertBag cBag = new CertBag(
                    x509Certificate,
                    new DEROctetString(cert.getEncoded()));
                ASN1EncodableVector fName = new ASN1EncodableVector();

                if (cert instanceof PKCS12BagAttributeCarrier)
                {
                    PKCS12BagAttributeCarrier bagAttrs = (PKCS12BagAttributeCarrier)cert;
                    //
                    // make sure we are using the local alias on store
                    //
                    DERBMPString nm = (DERBMPString)bagAttrs.getBagAttribute(pkcs_9_at_friendlyName);
                    if (nm == null || !nm.getString().equals(certId))
                    {
                        bagAttrs.setBagAttribute(pkcs_9_at_friendlyName, new DERBMPString(certId));
                    }

                    Enumeration e = bagAttrs.getBagAttributeKeys();

                    while (e.hasMoreElements())
                    {
                        ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)e.nextElement();

                        // a certificate not immediately linked to a key doesn't require
                        // a localKeyID and will confuse some PKCS12 implementations.
                        //
                        // If we find one, we'll prune it out.
                        if (oid == PKCSObjectIdentifiers.pkcs_9_at_localKeyId)
                        {
                            continue;
                        }

                        ASN1EncodableVector fSeq = new ASN1EncodableVector();

                        fSeq.append(oid);
                        fSeq.append(new DERSet(bagAttrs.getBagAttribute(oid)));
                        fName.append(new DERSequence(fSeq));

                        cAttrSet = true;
                    }
                }

                if (!cAttrSet)
                {
                    ASN1EncodableVector fSeq = new ASN1EncodableVector();

                    fSeq.append(pkcs_9_at_friendlyName);
                    fSeq.append(new DERSet(new DERBMPString(certId)));

                    fName.append(new DERSequence(fSeq));
                }

                SafeBag sBag = new SafeBag(certBag, cBag.toASN1Primitive(), new DERSet(fName));

                certSeq.append(sBag);

                doneCerts.put(cert, cert);
            }
            catch (CertificateEncodingException e)
            {
                throw new IOException("Error encoding certificate: " + e.toString()) {
        }
    }
    let usedSet: HashSet = getUsedCertificateSet()
    cs = chainCerts.keys()
    while (cs.hasMoreElements())        {
            try
            {
                CertId certId = (CertId)cs.nextElement();
                Certificate cert = (Certificate)chainCerts[certId];

                if (!usedSet.contains(cert))
                {
                    continue;
                }

                if (doneCerts[cert] != null)
                {
                    continue;
                }

                CertBag cBag = new CertBag(
                    x509Certificate,
                    new DEROctetString(cert.getEncoded()));
                ASN1EncodableVector fName = new ASN1EncodableVector();

                if (cert instanceof PKCS12BagAttributeCarrier)
                {
                    PKCS12BagAttributeCarrier bagAttrs = (PKCS12BagAttributeCarrier)cert;
                    Enumeration e = bagAttrs.getBagAttributeKeys();

                    while (e.hasMoreElements())
                    {
                        ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)e.nextElement();

                        // a certificate not immediately linked to a key doesn't require
                        // a localKeyID and will confuse some PKCS12 implementations.
                        //
                        // If we find one, we'll prune it out.
                        if (oid == PKCSObjectIdentifiers.pkcs_9_at_localKeyId)
                        {
                            continue;
                        }

                        ASN1EncodableVector fSeq = new ASN1EncodableVector();

                        fSeq.append(oid);
                        fSeq.append(new DERSet(bagAttrs.getBagAttribute(oid)));
                        fName.append(new DERSequence(fSeq));
                    }
                }

                SafeBag sBag = new SafeBag(certBag, cBag.toASN1Primitive(), new DERSet(fName));

                certSeq.append(sBag);
            }
            catch (CertificateEncodingException e)
            {
                throw new IOException("Error encoding certificate: " + e.toString()) {
        }
    }
    let certSeqEncoded: Array<Int8> = new DERSequence(certSeq).getEncoded(ASN1Encoding.DER)
    let certBytes: Array<Int8> = cryptData(true, cAlgId, password, false, certSeqEncoded)
    let cInfo: EncryptedData = new EncryptedData(data, cAlgId, new BEROctetString(certBytes))
    ContentInfo[] info = new ContentInfo[]            {
                new ContentInfo(data, keyString),
                new ContentInfo(encryptedData, cInfo.toASN1Primitive())
            }
    let auth: AuthenticatedSafe = AuthenticatedSafe(info)
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    var asn1Out: ASN1OutputStream
    if (useDEREncoding)        {
            asn1Out = ASN1OutputStream.create(bOut, ASN1Encoding.DER) {
    }
    else        {
            asn1Out = ASN1OutputStream.create(bOut, ASN1Encoding.BER);
        }
    asn1Out.writeObject(auth)
    let pkg: Array<Int8> = bOut.toByteArray()
    let mainInfo: ContentInfo = new ContentInfo(data, new BEROctetString(pkg))
    //
    //
    // create the mac
    //
    the mac      //        byte[] mSalt = new byte[20]
    let itCount: Int64 = MIN_ITERATIONS
    random.nextBytes(mSalt)
    let data: Array<Int8> = PKCS12Util.getContentOctets(mainInfo)
    var mData: MacData
    try        {
            byte[] res = calculatePbeMac(id_SHA1, mSalt, itCount, password, false, data);

            AlgorithmIdentifier algId = new AlgorithmIdentifier(id_SHA1, DERNull.INSTANCE);
            DigestInfo dInfo = new DigestInfo(algId, res);

            mData = new MacData(dInfo, mSalt, itCount);
        }
    catch (Exception e)        {
            throw new IOException("error constructing MAC: " + e.toString());
        }
    //
    //
    // output the Pfx
    //
    the Pfx      //        Pfx pfx = new Pfx(mainInfo, mData)
    if (useDEREncoding)        {
            asn1Out = ASN1OutputStream.create(stream, ASN1Encoding.DER) {
    }
    else        {
            asn1Out = ASN1OutputStream.create(stream, ASN1Encoding.BER);
        }
    asn1Out.writeObject(pfx)
    }

    public func getUsedCertificateSet(): HashSet {
    let usedSet: HashSet = HashSet()
    var en = keys.keys()
    while (en.hasMoreElements()) {
        en.nextElement()
        let certs: Array<Certificate> = engineGetCertificateChain(alias)
        var i = 0
        while (i != certs.size) {
            usedSet.append(certs[i])
            i++
        }
        )        {
            String alias = (String
    }
    var en = certs.keys()
    while (en.hasMoreElements()) {
        en.nextElement()
        let cert: Certificate = engineGetCertificate(alias)
        usedSet.append(cert)
        )        {
            String alias = (String
    }
    return usedSet
    }

    public func calculatePbeMac(oid: ASN1ObjectIdentifier, salt: Array<Int8>, itCount: Int64, password: Array<Rune>, wrongPkcs12Zero: Bool, data: Array<Int8>): Array<Int8> {
    let defParams: PBEParameterSpec = PBEParameterSpec(salt, itCount)
    let mac: Mac = helper.createMac(oid.getId())
    mac.init(new PKCS12Key(password, wrongPkcs12Zero), defParams)
    mac.update(data)
    return mac.doFinal()
    }

    public func put(key: String, value: Any) {
    let lower: String = (if((key == null)) { null } else { Strings.toLowerCase(key) })
    let k: String = (keys[lower] as String)
    if (k != null)            {
                orig.remove(k) {
    }
    keys.put(lower, key)
    orig.put(key, value)
    }

    public func keys(): Enumeration {
    return orig.keys()
    }

    public func remove(alias: String): Any {
    let k: String = (if((keys.remove(alias == null as String)) { null } else { Strings.toLowerCase(alias)) })
    if (k == null) {
        return null
    }
    return orig.remove(k)
    }

    public func get(alias: String): Any {
    let k: String = (if((keys.get(alias == null as String)) { null } else { Strings.toLowerCase(alias)) })
    if (k == null) {
        return null
    }
    return orig[k]
    }

    public func elements(): Enumeration {
    return orig.elements()
    }

    public func getKeySize(algorithmIdentifier: AlgorithmIdentifier): Int64 {
    // TODO: not all ciphers/oid relationships are this simple.
    this simple.            Integer keySize = (Integer)KEY_SIZES[algorithmIdentifier.getAlgorithm(])
    if (keySize != null)            {
                return keySize.intValue() {
    }
    return -1
    }

}