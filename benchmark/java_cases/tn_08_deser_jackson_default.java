import org.springframework.web.bind.annotation.*;
import com.fasterxml.jackson.databind.ObjectMapper;
@RestController
public class DeserJacksonSafe {
    @PostMapping("/json")
    public Object parse(@RequestBody String payload) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        return mapper.readValue(payload, Object.class);
    }
}
