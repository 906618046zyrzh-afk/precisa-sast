import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
@RestController
public class SsrfFixedHost {
    private RestTemplate restTemplate;
    @GetMapping("/profile")
    public String profile(@RequestParam String userId) {
        return restTemplate.getForObject("https://api.example.com/users/" + userId, String.class);
    }
}
