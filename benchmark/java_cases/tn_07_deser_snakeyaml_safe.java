import org.springframework.web.bind.annotation.*;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
@RestController
public class DeserYamlSafe {
    @PostMapping("/yaml")
    public Object parse(@RequestBody String payload) {
        Yaml yaml = new Yaml(new SafeConstructor());
        return yaml.load(payload);
    }
}
