module.exports = (req, res, next) => {
    if (req.session.userId) return next();
    req.session.error = 'Please login first';
    res.redirect('/login');
};