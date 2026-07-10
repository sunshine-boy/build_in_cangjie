// InputStreamWithMAC.cj — 自动翻译
// 源: org.bouncycastle.cms.InputStreamWithMAC
// 模块: bouncycastle::cms

use bouncycastle::util::Arrays
use std::io

class InputStreamWithMAC {

    public func read(): Int64 {
    var ch: Int64
    if (!baseFinished)        {
            ch = base.read();
            if (ch < 0)
            {
                baseFinished = true;
                if (macProvider != null)
                {
                    macProvider.init();
                    mac = macProvider.getMAC() {
        ;
                }
                return mac[index++] & 0xFF;
            }
    }
    else        {
            if (index >= mac.size)
            {
                return -1;
            }
            return mac[index++] & 0xFF;
        }
    return ch
    }

    public func getMAC(): Array<Int8> {
    if (!baseFinished)        {
            throw new IllegalStateException("input stream not fully processed") {
    }
    return Arrays.clone(mac)
    }

}