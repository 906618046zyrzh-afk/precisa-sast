import org.springframework.web.bind.annotation.*;
import org.yaml.snakeyaml.Yaml;
@RestController
public class DeserYaml {
    @PostMapping("/yaml")
    public Object parse(@RequestBody String payload) {
        Yaml yaml = new Yaml();
        return yaml.load(payload);
    }
}
