import org.springframework.web.bind.annotation.*;
import java.security.Principal;

@RestController
@RequestMapping("/orders")
public class Tn23IdorOwnerChecked {
    private OrderRepository orderRepo;

    @GetMapping("/{orderId}")
    public Object getOrder(@PathVariable String orderId, Principal principal) {
        return orderRepo.findByIdAndOwnerId(orderId, principal.getName());
    }
}
