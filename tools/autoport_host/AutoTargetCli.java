import com.ksuadapt.rootapp.autoport.AutoTarget;
import com.ksuadapt.rootapp.autoport.BootImg;
import com.ksuadapt.rootapp.autoport.Kallsyms;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

/**
 * 宿主 JVM 回归：java AutoTargetCli <Image|boot.img> <release> <out.json> <out.h>
 * 纯离线，不依赖 Android。
 */
public class AutoTargetCli {
    public static void main(String[] args) throws Exception {
        if (args.length < 4) {
            System.err.println("usage: AutoTargetCli <image> <release> <out.json> <out.h>");
            System.exit(2);
        }
        byte[] d = Files.readAllBytes(Paths.get(args[0]));
        if (BootImg.isBootImg(d)) {
            byte[] before = d;
            d = BootImg.extractKernel(d);
            System.out.println("boot.img: " + before.length + " -> kernel " + d.length + " bytes");
        }
        long t0 = System.currentTimeMillis();
        Kallsyms ks = Kallsyms.parse(d);
        System.out.println("kallsyms: numSyms=" + ks.numSyms + " stext=" + Long.toHexString(ks.kernelTextBase)
                + " relocated=" + ks.relocatedApplied + " rela=" + ks.relaApplied + " ms=" + (System.currentTimeMillis() - t0));
        AutoTarget.Result r = AutoTarget.derive(d, ks, args[1]);
        if (!r.supported) {
            System.out.println("unsupported: " + AutoTarget.unsupportedMessage(args[1]) + " (image=" + args[0] + ")");
            System.exit(3);
        }
        Files.write(Paths.get(args[2]), AutoTarget.toJson(r).getBytes(StandardCharsets.UTF_8));
        Files.write(Paths.get(args[3]), AutoTarget.toHeader(r, args[1]).getBytes(StandardCharsets.UTF_8));
        System.out.println("derived=" + r.derived.size() + " unknown=" + r.unknown.size());
    }
}
