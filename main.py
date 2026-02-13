from datetime import timedelta
from multiprocessing import context
from wsgiref.validate import validator
import os 
from flask import Flask, render_template, request, redirect, url_for, flash
from flask_wtf import FlaskForm
from wtforms import StringField, TextAreaField,PasswordField, SubmitField
from wtforms.validators import InputRequired, Length, Email, EqualTo
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user


base_dir = os.path.dirname(os.path.realpath(__file__))

print(f"Base directory: {base_dir}")

app = Flask(__name__)

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(base_dir, 'users.db')
# app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY')
app.config['SECRET_KEY'] = 'dev-secret-key-change-this'
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)

# set up login manager
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

app.config['REMEMBER_COOKIE_DURATION'] = timedelta(days=30)
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=1)






class User(UserMixin, db.Model):
    table_name = 'user'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), nullable=False, unique=True)
    email = db.Column(db.String(150), nullable=False, unique=True)
    password = db.Column(db.String(150), nullable=False)
    
    # setup password hashing
    def set_password(self, password):
        self.password = bcrypt.generate_password_hash(password).decode('utf-8')
    
    def check_password(self, password):
        return bcrypt.check_password_hash(self.password, password)
    
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id)) 


    
# sign up form

class SignUpForm(FlaskForm):
    username = StringField(label='Username', validators=[InputRequired(message='Please enter a username')])
    email = StringField('Email', validators=[
        InputRequired(message='Email is required'),
        Email(message='Please enter a valid email address')
    ])
    password = PasswordField(label='Password', validators=[
        InputRequired(message='Password is required'),
        Length(min=8, max=20, message='Password must be 8-20 characters')
    ])
    password2 = PasswordField(label='Confirm Password', validators=[InputRequired(message='Please confirm your password'), EqualTo('password', message='Passwords must match')])
    submit = SubmitField(label='Sign Up')

# user login form
class LoginForm(FlaskForm):
    email = StringField('Email', validators=[
        InputRequired(message='Email is required'),
        Email(message='Please enter a valid email address')
    ])
    password = PasswordField(label='Password', validators=[InputRequired(message='Password is required')])
    submit = SubmitField(label='Log In')    
# edit user form
class EditUserForm(FlaskForm):
    username = StringField(label='Username', validators=[InputRequired(message='Please enter a username')])
    email = StringField('Email', validators=[
        InputRequired(message='Email is required'),
        Email(message='Please enter a valid email address')
    ])
    password = PasswordField(label='New Password (leave blank to keep current password)', validators=[
        Length(min=8, max=20, message='Password must be 8-20 characters'),
    ])
    submit = SubmitField(label='Update Account')
  
#   AUTHENTICATION ROUTES

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    form = SignUpForm()
    
    if current_user.is_authenticated:
        flash('You are already logged in.', 'info')
        return redirect(url_for('users'))
    
    if request.method == 'POST':
        if form.validate_on_submit():
            # Process the form data (e.g., save to database)
            username = form.username.data
            email = form.email.data             
            new_user = User(username=username, email=email)
            new_user.set_password(form.password.data)
            db.session.add(new_user)
            db.session.commit()
            
            
            flash('Sign up successful!', 'success')
            return redirect(url_for('users'))
        else:
            flash('Please correct the errors in the form.', 'danger')   
    return  render_template('signup.html', form=form)



@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    
    if current_user.is_authenticated:
        flash('You are already logged in.', 'info')
        return redirect(url_for('users'))
    if request.method == 'POST':
        if form.validate_on_submit():
            email = form.email.data
            password = form.password.data
            
            user = User.query.filter_by(email=email).first()
            if user and user.check_password(password):
                login_user(user)
                flash('Logged in successfully!', 'success')
                return redirect(url_for('users'))
            else:
                flash('Invalid email or password. Please try again.', 'danger')
    
    return render_template('login.html', form=form)

# logout route
@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


# USER RESOURCE ROUTES

  
@app.route('/users')
@login_required
def users():
    all_users = User.query.all()
    return render_template('index.html', users=all_users)

@app.route('/users/<int:user_id>')
@login_required
def user_detail(user_id):
    user = User.query.get_or_404(user_id)
    return render_template('user_detail.html', user=user)

# delet a user
@app.route('/users/<int:user_id>/delete', methods=['POST'])
@login_required
def delete_user(user_id):
    user = User.query.get_or_404(user_id)
    db.session.delete(user)
    db.session.commit()
    flash('User deleted successfully!', 'success')
    return redirect(url_for('users'))

# update a user
@app.route('/users/<int:user_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_user(user_id):
    user = User.query.get_or_404(user_id)
    form = EditUserForm(obj=user)
    
    if request.method == 'POST':
        if form.validate_on_submit():
            user.username = form.username.data
            user.email = form.email.data
            if form.password.data:
                user.set_password(form.password.data)
            db.session.commit()
            flash('User updated successfully!', 'success')
            return redirect(url_for('user_detail', user_id=user.id))
        else:
            flash('Please correct the errors in the form.', 'danger')
    
    return render_template('edit_user.html', form=form, user=user)


# Run the Flask application
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        
        
    app.run(debug=True)
