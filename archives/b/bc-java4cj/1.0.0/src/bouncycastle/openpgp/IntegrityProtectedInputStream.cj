// IntegrityProtectedInputStream.cj — 自动翻译
// 源: org.bouncycastle.openpgp.IntegrityProtectedInputStream
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::util::Exceptions
use std::io

class IntegrityProtectedInputStream {

    public func read(): Int64 {
    let i: Int64 = in.read()
    if (i == -1)        {
            close() {
    }
    return i
    }

    public func close() {
    super.close()
    if (esk.getEncData() instanceof SymmetricEncIntegrityPacket)        {
            SymmetricEncIntegrityPacket seipd = (SymmetricEncIntegrityPacket) esk.getEncData();
            if (seipd.getVersion() == SymmetricEncIntegrityPacket.VERSION_1)
            {
                try
                {
                    if (!esk.verify())
                    {
                        throw new PGPException("Malformed integrity protected data.");
                    }
                }
                catch (PGPException e)
                {
                    throw Exceptions.ioException(e.getMessage(), e) {
        ;
                }
            }
    }
    }

}