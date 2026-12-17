<?php

/*
 * This file is part of the 2amigos/yii2-usuario project.
 *
 * (c) 2amigOS! <http://2amigos.us/>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Da\User\Model;

use yii\behaviors\TimestampBehavior;
use yii\db\ActiveRecord;

/**
 * One impersonation started through the REST API.
 *
 * @property int         $id
 * @property int         $impersonator_id the administrator acting as the user
 * @property int         $user_id         the impersonated user
 * @property string|null $ip
 * @property string|null $user_agent
 * @property int         $created_at      when it started
 * @property int|null    $ended_at        when the administrator left it; `null` when it is still open or
 *                                        was abandoned (browser closed, token expired)
 */
class ImpersonationLog extends ActiveRecord
{
    /**
     * {@inheritdoc}
     */
    public static function tableName()
    {
        return '{{%impersonation_log}}';
    }

    /**
     * {@inheritdoc}
     */
    public function behaviors()
    {
        return [
            [
                'class' => TimestampBehavior::class,
                'updatedAtAttribute' => false,
            ],
        ];
    }

    /**
     * {@inheritdoc}
     */
    public function rules()
    {
        return [
            [['impersonator_id', 'user_id'], 'required'],
            [['impersonator_id', 'user_id', 'ended_at'], 'integer'],
            ['ip', 'string', 'max' => 45],
            ['user_agent', 'string', 'max' => 255],
        ];
    }
}
