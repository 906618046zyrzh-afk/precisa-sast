import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
@RestController
public class SsrfRest {
    private RestTemplate restTemplate;
    @GetMapping("/proxy")
    public String proxy(@RequestParam String url) {
        return restTemplate.getForObject(url, String.class);
    }
}
