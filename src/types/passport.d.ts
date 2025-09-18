// Extend the built-in Express.User interface to include our custom User fields
import { User as AppUser } from "../mockDBUsers";

declare global {
  namespace Express {
    interface User extends AppUser {} // adds username + password to Express.User
  }
}
