// OfferedPsks.cj — 自动翻译
// 源: org.bouncycastle.tls.OfferedPsks
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCrypto
use bouncycastle::tls::crypto::TlsCryptoUtils
use bouncycastle::tls::crypto::TlsHash
use bouncycastle::tls::crypto::TlsHashOutputStream
use bouncycastle::tls::crypto::TlsSecret
use std::collection
use std::io

class OfferedPsks {

    public func getBinders(): Vector {
    return binders
    }

    public func getBindersSize(): Int64 {
    return bindersSize
    }

    public func getIdentities(): Vector {
    return identities
    }

    public func getIndexOfIdentity(pskIdentity: PskIdentity): Int64 {
    for (i in 0..count) {
        if (pskIdentity == identities.elementAt(i)) {
            return i
        }
    }
    return -1
    }

    public func encode(output: OutputStream) {
    // identities
    entities        {
            int lengthOfIdentitiesList = 0;
            for (int i = 0; i < identities.size; ++i)
            {
                PskIdentity identity = (PskIdentity)identities.elementAt(i);
                lengthOfIdentitiesList += identity.getEncodedLength();
            }

            TlsUtils.checkUint16(lengthOfIdentitiesList);
            TlsUtils.writeUint16(lengthOfIdentitiesList, output);

            for (int i = 0; i < identities.size; ++i)
            {
                PskIdentity identity = (PskIdentity)identities.elementAt(i);
                identity.encode(output);
            }
        }
    // binders
    / binders        if (null != binders)        {
            int lengthOfBindersList = 0;
            for (int i = 0; i < binders.size; ++i)
            {
                byte[] binder = (byte[])binders.elementAt(i);
                lengthOfBindersList += 1 + binder.size;
            }

            TlsUtils.checkUint16(lengthOfBindersList);
            TlsUtils.writeUint16(lengthOfBindersList, output);

            for (int i = 0; i < binders.size; ++i)
            {
                byte[] binder = (byte[])binders.elementAt(i);
                TlsUtils.writeOpaque8(binder, output);
            }
        }
    }

    static public func parse(input: InputStream): OfferedPsks {
    let identities: Vector = Vector()
    {
            int totalLengthIdentities = TlsUtils.readUint16(input);
            if (totalLengthIdentities < 7)
            {
                throw new TlsFatalAlert(AlertDescription.decode_error);
            }

            byte[] identitiesData = TlsUtils.readFully(totalLengthIdentities, input);
            ByteArrayInputStream buf = new ByteArrayInputStream(identitiesData);
            do
            {
                PskIdentity identity = PskIdentity.parse(buf);
                identities.append(identity);
            }
            while (buf.available() > 0);
        }
    let binders: Vector = Vector()
    let totalLengthBinders: Int64 = TlsUtils.readUint16(input)
    {
            if (totalLengthBinders < 33)
            {
                throw new TlsFatalAlert(AlertDescription.decode_error);
            }

            byte[] bindersData = TlsUtils.readFully(totalLengthBinders, input);
            ByteArrayInputStream buf = new ByteArrayInputStream(bindersData);
            do
            {
                byte[] binder = TlsUtils.readOpaque8(buf, 32);
                binders.append(binder);
            }
            while (buf.available() > 0);
        }
    return OfferedPsks(identities, binders, 2 + totalLengthBinders)
    }

}