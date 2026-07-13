// Ejecutar una sola vez: node setup.js
const bcrypt = require('bcryptjs');
const fs = require('fs');
const path = require('path');

const password = process.argv[2] || 'Sistema33!';
const hash = bcrypt.hashSync(password, 10);

const users = [
  {
    id: 1,
    name: "Fernanda Conde",
    email: "ferconecta111@gmail.com",
    password: hash,
    role: "admin"
  }
];

fs.writeFileSync(path.join(__dirname, 'data/users.json'), JSON.stringify(users, null, 2));
console.log('');
console.log('✅ Usuario admin creado:');
console.log('   Email:     ferconecta111@gmail.com');
console.log(`   Password:  ${password}`);
console.log('');
console.log('Ahora corre: npm start');
