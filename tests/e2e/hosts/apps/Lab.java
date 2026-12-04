import java.util.ArrayList;
import java.util.List;

/** Lab app: a deadlock, lock contention, a nearly full heap with constant full GCs, an OutOfMemoryError. */
public class Lab {
    static final Object ORDERS = new Object(), PAYMENTS = new Object(), CACHE = new Object();
    static final List<byte[]> KEEP = new ArrayList<>();

    static void pause(long ms) { try { Thread.sleep(ms); } catch (InterruptedException e) { } }

    public static void main(String[] args) {
        System.out.println("order service started");
        new Thread(() -> { synchronized (ORDERS) { pause(300); synchronized (PAYMENTS) { } } }, "order-worker").start();
        new Thread(() -> { synchronized (PAYMENTS) { pause(300); synchronized (ORDERS) { } } }, "payment-worker").start();
        new Thread(() -> { synchronized (CACHE) { pause(Long.MAX_VALUE); } }, "cache-refresher").start();
        for (int i = 1; i <= 6; i++) {
            new Thread(() -> { synchronized (CACHE) { } }, "http-exec-" + i).start();
        }
        try {
            byte[] tooBig = new byte[512 * 1024 * 1024];
            System.out.println(tooBig.length);
        } catch (OutOfMemoryError e) {
            e.printStackTrace(System.out);
        }
        long max = Runtime.getRuntime().maxMemory();
        while (KEEP.size() * 1048576L < max * 70 / 100) KEEP.add(new byte[1048576]);
        byte[][] ring = new byte[160][];
        for (long i = 0; ; i++) {          // objects that live a little: promoted, then garbage
            ring[(int) (i % ring.length)] = new byte[65536];
            if (i % 2000 == 0) pause(5);
        }
    }
}
