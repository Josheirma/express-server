import bcrypt from 'bcryptjs';

// Define a TypeScript interface for a user
export interface User {
  username: string;
  password: string; // hashed password
  role: "user" | "admin"
}

// export interface AuthenticatedRequest extends Request {
//   user: {
//     username: string;
//     role: "user" | "admin";
//   };
// }

// Sample in-memory users array
export const users: User[] = [
  {
    username: 'testuser',
    password: bcrypt.hashSync('password123', 10),
    role: "admin"
  }
];

