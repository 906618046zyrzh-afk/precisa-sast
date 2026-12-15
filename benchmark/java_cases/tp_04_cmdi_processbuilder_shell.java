import org.springframework.web.bind.annotation.*;
@RestController
public class CmdiShell {
    @GetMapping("/ls")
    public void list(@RequestParam String dir) throws Exception {
        ProcessBuilder pb = new ProcessBuilder("/bin/sh", "-c", "ls -la " + dir);
        pb.start();
    }
}
