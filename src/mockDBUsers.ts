import bcrypt from 'bcryptjs';

// Define a TypeScript interface for a user
export interface User {
  username: string;
  password: string; // hashed password
  role: "user" | "admin"
}
// Sample in-memory users array
export const mockDBUsers: User[] = [
  {
    username: 'test@gmail.com',
    password: bcrypt.hashSync('test', 10),
    role: "admin"
  }
];

