import org.springframework.web.bind.annotation.*;
@RestController
public class CmdiRuntime {
    @GetMapping("/ping")
    public void ping(@RequestParam String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }
}
