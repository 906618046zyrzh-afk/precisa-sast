import org.springframework.web.bind.annotation.*;
@RestController
public class XssSpringHtml {
    @GetMapping(value = "/greet", produces = "text/html")
    public String greet(@RequestParam String name) {
        return "<div>Hello " + name + "</div>";
    }
}
