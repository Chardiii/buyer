from flask import Flask, render_template, request, redirect, url_for, session, flash
import mysql.connector
from mysql.connector import Error
import secrets
from datetime import datetime, timedelta
from werkzeug.utils import secure_filename
import os

app = Flask(__name__)

# Secret key for session
app.secret_key = "mode_s7vn_secret"
app.permanent_session_lifetime = timedelta(minutes=30)

# Database connection
def get_db_connection():
    try:
        conn = mysql.connector.connect(
            host='localhost',
            user='root',       # change if needed
            password='',       # change if needed
            database='modes7vn'  # change to your actual DB name
        )
        return conn
    except Error as e:
        print("Error while connecting to database:", e)
        return None

# ---------------- Signup ----------------
@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']   # ⚠️ plaintext for now
        role = "buyer"  # default role
        email = request.form.get('email')

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        # Check if username already exists
        cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
        existing_user = cursor.fetchone()

        if existing_user:
            flash("Username already exists. Please choose another one.", "danger")
            cursor.close()
            conn.close()
            return redirect(url_for('signup'))

        # Insert new user
        cursor.execute("""
            INSERT INTO users (username, password, role, email)
            VALUES (%s, %s, %s, %s)
        """, (username, password, role, email))

        conn.commit()
        cursor.close()
        conn.close()

        flash("Signup successful! Please login.", "success")
        return redirect(url_for('login'))

    return render_template("signup.html")


# ---------------- Login ----------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']   # ⚠️ plaintext for now

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        cursor.execute("SELECT * FROM users WHERE username = %s AND password = %s", (email, password))
        user = cursor.fetchone()

        cursor.close()
        conn.close()

        if user:
            session['user_id'] = user['user_id']
            session['username'] = user['username']
            session['role'] = user['role']

            flash(f"Welcome back, {user['username']}!", "success")

            # Redirect based on role
            if user['role'] == 'buyer':
                return redirect(url_for('buyer_dashboard'))
            elif user['role'] == 'seller':
                return redirect(url_for('seller_dashboard'))
            elif user['role'] == 'admin':
                return redirect(url_for('admin_dashboard'))
            elif user['role'] == 'rider':
                return redirect(url_for('rider_dashboard'))
            else:
                return redirect(url_for('index'))
        else:
            flash("Invalid username or password.", "danger")

    return render_template("login.html")


# ---------------- Logout ----------------
@app.route('/logout')
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for('login'))

# ---------------- Forgot Password ----------------
@app.route('/forgot_password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form['email']

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
        user = cursor.fetchone()

        if not user:
            flash("Email not found.", "danger")
            cursor.close()
            conn.close()
            return redirect(url_for('forgot_password'))

        # Generate reset token
        token = secrets.token_urlsafe(16)
        expiry = datetime.now() + timedelta(minutes=30)  # 30 min expiry

        cursor.execute(
            "UPDATE users SET reset_token=%s, reset_token_expiry=%s WHERE email=%s",
            (token, expiry, email)
        )
        conn.commit()

        cursor.close()
        conn.close()

        # For now, just show reset link (later we can send email)
        flash(f"Password reset link (valid 30 mins): /reset_password/{token}", "info")
        return redirect(url_for('login'))

    return render_template("forgot_password.html")


# ---------------- Reset Password ----------------
@app.route('/reset_password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("SELECT * FROM users WHERE reset_token=%s", (token,))
    user = cursor.fetchone()

    if not user or not user['reset_token_expiry'] or datetime.now() > user['reset_token_expiry']:
        flash("Invalid or expired reset token.", "danger")
        cursor.close()
        conn.close()
        return redirect(url_for('forgot_password'))

    if request.method == 'POST':
        new_password = request.form['password']
        confirm_password = request.form['confirm_password']

        if new_password != confirm_password:
            flash("Passwords do not match.", "danger")
            return redirect(url_for('reset_password', token=token))

        # Update password (⚠ plaintext for now)
        cursor.execute(
            "UPDATE users SET password=%s, reset_token=NULL, reset_token_expiry=NULL WHERE user_id=%s",
            (new_password, user['user_id'])
        )
        conn.commit()

        cursor.close()
        conn.close()

        flash("Password reset successfully. Please login.", "success")
        return redirect(url_for('login'))

    cursor.close()
    conn.close()
    return render_template("reset_password.html", token=token)

# Folder for uploads
UPLOAD_FOLDER = 'static/uploads'
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# ---------------- Profile Management ----------------
@app.route('/profile', methods=['GET', 'POST'])
def buyer_profile():
    if 'user_id' not in session:
        flash("Please log in first.", "warning")
        return redirect(url_for('login'))

    user_id = session['user_id']
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    # Get user data
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    user = cursor.fetchone()

    if request.method == 'POST':
        name = request.form['username']
        phone = request.form['phone']
        address = request.form['address']

        # Handle profile image
        profile_image = user['profile_image']
        if 'profile_image' in request.files:
            file = request.files['profile_image']
            if file and file.filename != '':
                filename = secure_filename(file.filename)
                filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
                file.save(filepath)
                profile_image = filename  # store filename in DB

        cursor.execute("""
            UPDATE users 
            SET username = %s, phone_number = %s, address = %s, profile_image = %s
            WHERE id = %s
        """, (name, phone, address, profile_image, user_id))

        conn.commit()
        flash("Profile updated successfully!", "success")
        return redirect(url_for('buyer_profile'))

    cursor.close()
    conn.close()
    return render_template('profile.html', user=user)

@app.context_processor
def inject_notifications():
    if 'user_id' in session:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM notifications WHERE user_id = %s AND is_read = FALSE", (session['user_id'],))
        unread_count = cursor.fetchone()[0]
        cursor.close()
        conn.close()
        return dict(unread_count=unread_count)
    return dict(unread_count=0)

# ---------------- Landing Page ----------------
@app.route('/')
def index():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    # Fetch categories
    cursor.execute("SELECT category_id, name, image FROM categories LIMIT 6")
    categories = cursor.fetchall()

    # Fetch featured products (let's just get latest 6 for now)
    cursor.execute("SELECT product_id, name, price, image FROM products ORDER BY created_at DESC LIMIT 6")
    featured = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template("index.html", categories=categories, featured=featured)

# ---------------- Products (list / search / filter) ----------------
@app.route('/products')
def products():
    q = request.args.get('q', '').strip()                # search query
    category = request.args.get('category', '').strip()  # filter by category
    min_price = request.args.get('min_price', '').strip()
    max_price = request.args.get('max_price', '').strip()
    size = request.args.get('size', '').strip()
    rating = request.args.get('rating', '').strip()

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    base_query = "SELECT * FROM products"
    where_clauses = []
    params = []

    # Search by name/description
    if q:
        where_clauses.append("(name LIKE %s OR description LIKE %s)")
        params.extend([f"%{q}%", f"%{q}%"])

    # Filter by category
    if category:
        where_clauses.append("category = %s")
        params.append(category)

    # Filter by price range
    if min_price and max_price:
        where_clauses.append("price BETWEEN %s AND %s")
        params.extend([min_price, max_price])
    elif min_price:
        where_clauses.append("price >= %s")
        params.append(min_price)
    elif max_price:
        where_clauses.append("price <= %s")
        params.append(max_price)

    # Filter by size
    if size:
        where_clauses.append("size = %s")
        params.append(size)

    # Filter by rating
    if rating:
        where_clauses.append("rating >= %s")
        params.append(rating)

    # Combine query
    if where_clauses:
        query = base_query + " WHERE " + " AND ".join(where_clauses) + " ORDER BY product_id DESC"
    else:
        query = base_query + " ORDER BY product_id DESC"

    cursor.execute(query, tuple(params))
    items = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template('products.html', products=items, q=q, category=category,
                           min_price=min_price, max_price=max_price, size=size, rating=rating)

# ---------------- Product Details + Reviews ----------------
@app.route('/product/<int:product_id>', methods=['GET', 'POST'])
def product_details(product_id):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    # Fetch product
    cursor.execute("SELECT * FROM products WHERE product_id = %s", (product_id,))
    product = cursor.fetchone()

    if not product:
        cursor.close()
        conn.close()
        flash("Product not found.", "danger")
        return redirect(url_for('products'))

    # Handle new review submission
    if request.method == 'POST':
        if 'user_id' not in session:
            flash("Please login to leave a review.", "warning")
            return redirect(url_for('login'))

        rating = int(request.form['rating'])
        comment = request.form['comment']
        user_id = session['user_id']

        cursor.execute("""
            INSERT INTO reviews (product_id, user_id, rating, comment)
            VALUES (%s, %s, %s, %s)
        """, (product_id, user_id, rating, comment))
        conn.commit()

        flash("Review submitted!", "success")
        return redirect(url_for('product_details', product_id=product_id))

    # Fetch reviews
    cursor.execute("""
        SELECT r.*, u.username 
        FROM reviews r 
        JOIN users u ON r.user_id = u.user_id
        WHERE r.product_id = %s
        ORDER BY r.created_at DESC
    """, (product_id,))
    reviews = cursor.fetchall()

    # Calculate average rating
    cursor.execute("SELECT AVG(rating) as avg_rating FROM reviews WHERE product_id = %s", (product_id,))
    avg_rating = cursor.fetchone()['avg_rating']

     # ✅ Check if in wishlist
    in_wishlist = False
    if 'user_id' in session:
        cursor.execute("SELECT 1 FROM wishlists WHERE user_id=%s AND product_id=%s",
                       (session['user_id'], product_id))
        in_wishlist = cursor.fetchone() is not None

    cursor.close()
    conn.close()

    return render_template("product_details.html", product=product, reviews=reviews, avg_rating=avg_rating, in_wishlist=in_wishlist)

# ---------------- Wishlist ----------------
@app.route('/wishlist')
def wishlist():
    if 'user_id' not in session:
        flash("Please login to view your wishlist.", "warning")
        return redirect(url_for('login'))

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT w.wishlist_id, p.product_id, p.name, p.price, p.image
        FROM wishlists w
        JOIN products p ON w.product_id = p.product_id
        WHERE w.user_id = %s
        ORDER BY w.created_at DESC
    """, (session['user_id'],))
    items = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template("wishlist.html", items=items)


@app.route('/add_to_wishlist/<int:product_id>')
def add_to_wishlist(product_id):
    if 'user_id' not in session:
        flash("Please login first.", "warning")
        return redirect(url_for('login'))

    conn = get_db_connection()
    cursor = conn.cursor()

    # Insert only if not already in wishlist
    try:
        cursor.execute("""
            INSERT INTO wishlists (user_id, product_id) VALUES (%s, %s)
        """, (session['user_id'], product_id))
        conn.commit()
        flash("Added to your wishlist ❤️", "success")
    except:
        flash("Already in your wishlist.", "info")

    cursor.close()
    conn.close()
    return redirect(request.referrer or url_for('wishlist'))


@app.route('/remove_from_wishlist/<int:product_id>')
def remove_from_wishlist(product_id):
    if 'user_id' not in session:
        flash("Please login first.", "warning")
        return redirect(url_for('login'))

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM wishlists WHERE user_id=%s AND product_id=%s",
                   (session['user_id'], product_id))
    conn.commit()
    cursor.close()
    conn.close()

    flash("Removed from wishlist ❌", "info")
    return redirect(request.referrer or url_for('wishlist'))



if __name__ == '__main__':
    app.run(debug=True)
