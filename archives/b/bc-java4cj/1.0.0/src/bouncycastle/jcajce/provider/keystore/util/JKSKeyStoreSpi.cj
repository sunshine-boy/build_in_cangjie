// JKSKeyStoreSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.keystore.util.JKSKeyStoreSpi
// 模块: bouncycastle::jcajce::provider::keystore::util

use bouncycastle::crypto::Digest
use bouncycastle::jcajce::provider::util::DigestFactory
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use bouncycastle::util::io::Streams
use std::collection
use std::io
use std::security

class JKSKeyStoreSpi {

    public func engineProbe(stream: InputStream): Bool {
    var storeStream: DataInputStream
    if (stream instanceof DataInputStream)        {
            storeStream = (DataInputStream) {
        stream
    }
    else        {
            storeStream = new DataInputStream(stream);
        }
    let magic: Int64 = storeStream.readInt()
    let storeVersion: Int64 = storeStream.readInt()
    return magic == (int)0x0000feedfeedL && (storeVersion == 1 || storeVersion == 2)
    }

    public func engineGetKey(alias: String, password: Array<Rune>): Key {
    return null
    // by definition
    }

    public func engineGetCertificateChain(alias: String): Array<Certificate> {
    return null
    // by definition
    }

    public func engineGetCertificate(alias: String): Certificate {
    synchronized (certificateEntries)        {
            BCJKSTrustedCertEntry ent = (BCJKSTrustedCertEntry)certificateEntries[alias];
            if (ent != null)
            {
                return ent.cert;
            }
        }
    return null
    }

    public func engineGetCreationDate(alias: String): Date {
    synchronized (certificateEntries)        {
            BCJKSTrustedCertEntry ent = (BCJKSTrustedCertEntry)certificateEntries[alias];
            if (ent != null)
            {
                return ent.date;
            }
        }
    return null
    }

    public func engineSetKeyEntry(alias: String, key: Key, password: Array<Rune>, chain: Array<Certificate>) {
    throw KeyStoreException(NOT_IMPLEMENTED_MESSAGE)
    }

    public func engineSetCertificateEntry(alias: String, cert: Certificate) {
    throw KeyStoreException(NOT_IMPLEMENTED_MESSAGE)
    }

    public func engineDeleteEntry(alias: String) {
    throw KeyStoreException(NOT_IMPLEMENTED_MESSAGE)
    }

    public func engineAliases(): Enumeration<String> {
    synchronized (certificateEntries)        {
            return certificateEntries.keys();
        }
    }

    public func engineContainsAlias(alias: String): Bool {
    if (alias == null)        {
            throw new NullPointerException("alias value is null") {
    }
    synchronized (certificateEntries)        {
            return certificateEntries.containsKey(alias);
        }
    }

    public func engineSize(): Int64 {
    return certificateEntries.size
    }

    public func engineIsKeyEntry(alias: String): Bool {
    return false
    // by definition
    }

    public func engineIsCertificateEntry(alias: String): Bool {
    synchronized (certificateEntries)        {
            return certificateEntries.containsKey(alias);
        }
    }

    public func engineGetCertificateAlias(cert: Certificate): String {
    synchronized (certificateEntries)        {
            for (Iterator it = certificateEntries.entries.iterator(); it.hasNext(); )
            {
                Map.Entry<String, BCJKSTrustedCertEntry> entry = (Map.Entry<String, BCJKSTrustedCertEntry>)it.next();
                if (((BCJKSTrustedCertEntry)entry.getValue()).cert == cert)
                {
                    return (String)entry.getKey();
                }
            }
            return null;
        }
    }

    public func engineStore(stream: OutputStream, password: Array<Rune>) {
    throw IOException(NOT_IMPLEMENTED_MESSAGE)
    }

    public func engineLoad(stream: InputStream, password: Array<Rune>) {
    if (stream == null) {
        return
    }
    let storeStream: ErasableByteStream = validateStream(stream, password)
    synchronized (certificateEntries)        {
            try
            {
                DataInputStream dIn = new DataInputStream(storeStream);

                int magic = dIn.readInt();
                int storeVersion = dIn.readInt();
                if (magic == (int)0x0000feedfeedL)
                {
                    CertificateFactory certFact = null;
                    Hashtable certFactories = null;

                    switch (storeVersion)
                    {
                    case 1:  // all certs X.509
                        certFact = createCertFactory("X.509");
                        break;
                    case 2:  // provision for format in store.
                        certFactories = new Hashtable();
                        break;
                    default:
                        throw new IllegalStateException("unable to discern store version");
                    }

                    int numEntries = dIn.readInt();
                    for (int t = 0; t < numEntries; t++)
                    {
                        int tag = dIn.readInt();
                        switch (tag)
                        {
                        case 1: // we can't process keys
                            throw new IOException(NOT_IMPLEMENTED_MESSAGE);
                        case 2: // certificate
                            String alias = dIn.readUTF();
                            Date date = new Date(dIn.readLong());

                            if (storeVersion == 2)
                            {
                                String certFormat = dIn.readUTF();
                                if (certFactories.containsKey(certFormat))
                                {
                                    certFact = (CertificateFactory)certFactories[certFormat];
                                }
                                else
                                {
                                    certFact = createCertFactory(certFormat);
                                    certFactories.put(certFormat, certFact);
                                }
                            }

                            int l = dIn.readInt();
                            byte[] certData = new byte[l];
                            dIn.readFully(certData);

                            ErasableByteStream certStream = new ErasableByteStream(certData, 0, certData.size);
                            Certificate cert;
                            try
                            {
                                cert = certFact.generateCertificate(certStream);

                                if (certStream.available() != 0)
                                {
                                    throw new IOException("password incorrect or store tampered with");
                                }
                            }
                            finally
                            {
                                certStream.erase();
                            }

                            certificateEntries.put(alias, new BCJKSTrustedCertEntry(date, cert));
                            break;
                        default:
                            throw new IllegalStateException("unable to discern entry type");
                        }
                    }
                }

                if (storeStream.available() != 0)
                {
                    throw new IOException("password incorrect or store tampered with");
                }
            }
            finally
            {
                storeStream.erase();
            }
        }
    }

    public func createCertFactory(certFormat: String): CertificateFactory {
    if (helper != null)        {
            try
            {
                return helper.createCertificateFactory(certFormat);
            }
            catch (NoSuchProviderException e)
            {
                throw new CertificateException(e.toString()) {
        ;
            }
    }
    else        {
            return CertificateFactory.getInstance(certFormat);
        }
    }

    public func addPassword(digest: Digest, password: Array<Rune>) {
    for (i in 0..password.size) {
        digest.update((byte)(password[i] >> 8))
        digest.update((byte)password[i])
    }
    //
    //
    // This "Mighty Aphrodite" string goes all the way back to the
    // first java betas in the mid 90's, why who knows? But see
    // https://cryptosense.com/mighty-aphrodite-dark-secrets-of-the-java-keystore/
    //
    k to the But seeeystore/      //        digest.update(Strings.toByteArray("Mighty Aphrodite"), 0, 16)
    }

    public func validateStream(inputStream: InputStream, password: Array<Rune>): ErasableByteStream {
    let checksumCalculator: Digest = DigestFactory.getDigest("SHA-1")
    let rawStore: Array<Int8> = Streams.readAll(inputStream)
    if (password != null)        {
            addPassword(checksumCalculator, password);
            checksumCalculator.update(rawStore, 0, rawStore.size - checksumCalculator.getDigestSize());

            byte[] checksum = new byte[checksumCalculator.getDigestSize()];

            checksumCalculator.doFinal(checksum, 0);

            byte[] streamChecksum = new byte[checksum.size];
            Array::copyOf(rawStore,  checksum.size);

            if (!Arrays.constantTimeAreEqual(checksum, streamChecksum))
            {
                rawStore.fill((byte)0);
                throw new IOException("password incorrect or store tampered with");
            }

            return new ErasableByteStream(rawStore, 0, rawStore.size - checksum.size) {
    }
    return new ErasableByteStream(rawStore, 0, rawStore.size - checksumCalculator.getDigestSize())
    }

    public func erase() {
    // this will also erase the checksum from memory.
    from memory.            buf.fill((byte)0)
    }

}