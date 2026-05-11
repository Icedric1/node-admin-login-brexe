const User = require('../models/User');
const bcrypt = require('bcrypt');

exports.showLogin = (req, res) => {
    if (req.session.userId) return res.redirect('/dashboard');
    res.render('auth/login', { title: 'Login', errors: null, email: '' });
};

exports.login = async (req, res) => {
    const { email, password } = req.body;
    let errors = [];

    if (!email) errors.push('Email is required');
    if (!password) errors.push('Password is required');

    if (errors.length === 0) {
        const user = await User.findByEmail(email);
        if (user && await User.verifyPassword(password, user.password)) {
            req.session.userId = user.id;
            req.session.username = user.username;
            req.session.email = user.email;
            return res.redirect('/dashboard');
        } else {
            errors.push('Invalid email or password');
        }
    }
    res.render('auth/login', { title: 'Login', errors, email });
};

exports.showRegister = (req, res) => {
    if (req.session.userId) return res.redirect('/dashboard');
    res.render('auth/register', { title: 'Register', errors: null, username: '', email: '' });
};

exports.register = async (req, res) => {
    const { username, email, password, confirm_password } = req.body;
    let errors = [];

    if (!username) errors.push('Username is required');
    else if (username.length < 3) errors.push('Username must be at least 3 characters');
    if (!email) errors.push('Email is required');
    else if (!/^\S+@\S+\.\S+$/.test(email)) errors.push('Invalid email format');
    if (!password) errors.push('Password is required');
    else if (password.length < 6) errors.push('Password must be at least 6 characters');
    if (password !== confirm_password) errors.push('Passwords do not match');

    if (errors.length === 0) {
        const existingEmail = await User.findByEmail(email);
        const existingUser = await User.findByUsername(username);
        if (existingEmail) errors.push('Email already registered');
        else if (existingUser) errors.push('Username already taken');
        else {
            await User.create({ username, email, password });
            req.session.success = 'Registration successful! Please login.';
            return res.redirect('/login');
        }
    }
    res.render('auth/register', { title: 'Register', errors, username, email });
};

exports.dashboard = (req, res) => {
    if (!req.session.userId) {
        req.session.error = 'Please login to access dashboard';
        return res.redirect('/login');
    }
    res.render('dashboard', {
        title: 'Dashboard',
        username: req.session.username,
        email: req.session.email
    });
};

exports.logout = (req, res) => {
    req.session.destroy((err) => {
        if (err) console.error(err);
        res.redirect('/login');
    });
};