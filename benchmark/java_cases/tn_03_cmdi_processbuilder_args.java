import org.springframework.web.bind.annotation.*;
@RestController
public class CmdiSafeArgs {
    @GetMapping("/ls")
    public void list(@RequestParam String dir) throws Exception {
        ProcessBuilder pb = new ProcessBuilder("ls", "-la", dir);
        pb.start();
    }
}
